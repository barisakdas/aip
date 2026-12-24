// Required operator-owned, per-PR store. Only signed objections can become attestations.
import assert from 'node:assert/strict';
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import { closeSync, fsyncSync, lstatSync, openSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync,
  statSync, writeFileSync, writeSync } from 'node:fs';
import { basename, isAbsolute, join, relative, sep } from 'node:path';
import { execFileSync } from 'node:child_process';

const fields = ['schemaVersion','changeId','gateId','decision','subjectDigest','policyDigest',
  'approverId','keyId','issuedAt','expiresAt','reason'];
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const id = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const hex = /^[a-f0-9]{64}$/;

function instant(value) {
  const m = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z$/.exec(value);
  assert(m && new Date(m[1]+'Z').toISOString() === m[1]+'.000Z', 'invalid UTC timestamp');
  return BigInt(Date.parse(m[1]+'Z'))*1000000n + BigInt((m[2] || '').padEnd(9,'0'));
}

function parse(bytes) {
  const text = new TextDecoder('utf-8',{fatal:true}).decode(bytes);
  const r = JSON.parse(text);
  // A flat, compact CLI document. Reject duplicate names and non-string/extra fields.
  assert(r && Object.keys(r).length === fields.length+1 &&
    [...fields,'signature'].every(k => Object.hasOwn(r,k) && typeof r[k]==='string' && r[k].isWellFormed()));
  const compact = JSON.stringify(r);
  const goEscaped = compact.replace(/[<>&\u2028\u2029]/g,c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0'));
  assert([compact,goEscaped].includes(text.trim()) && r.schemaVersion==='g1-approval-1' && r.decision==='reject');
  assert([r.changeId,r.gateId,r.approverId,r.keyId].every(x=>id.test(x)) &&
    hex.test(r.policyDigest) && hex.test(r.subjectDigest) &&
    /^[^\u0000-\u001f\u007f-\u009f]{1,500}$/u.test(r.reason));
  assert(instant(r.expiresAt)>instant(r.issuedAt));
  return r;
}

export function readStore(dir, pr, excluded) {
  assert(isAbsolute(dir) && basename(dir)==='pr-'+pr && lstatSync(dir).isDirectory());
  // realpathSync.native on every side: the JS realpathSync keeps a Windows 8.3 short name, so a short
  // alias of a checkout would compare as a different directory and pass the containment checks.
  const root = realpathSync.native(dir);
  assert(basename(root)==='pr-'+pr);
  for (const p of excluded) assert(outside(root,realpathSync.native(p)), 'store inside checkout');
  const files = readdirSync(root).sort();
  assert(files.length<=256);
  const records = files.map(name=>{
    assert(/^[a-f0-9]{64}\.json$/.test(name));
    const file = join(root,name), info = lstatSync(file);
    assert(info.isFile() && info.nlink===1 && info.size<=16384);
    const bytes = readFileSync(file);
    assert.equal(sha(bytes)+'.json',name);
    return parse(bytes);
  });
  return {records,files,root};
}

function outside(child, parent) {
  const rel = relative(parent,child);
  return isAbsolute(rel) || rel.startsWith('..'+sep) || rel==='..';
}

// Inventory freshness (rollback and replay protection).
//
// The records custodian keeps an append-only log per PR. It starts at sequence 0 with the
// empty list and raises the sequence for every appended rejection file, so the sequence is never
// below the number of stored files. Through their own channel they supply one signed token:
//
//   <sequence>:<digest>:<signature>
//
// digest    = SHA-256 of JSON {schemaVersion:'g1-inventory-2',pr,sequence,files} (sorted names).
// signature = Ed25519 by the custodian's key over exactly these UTF-8 bytes, no trailing newline:
//             "aip-g1-inventory-2\n" + repository + "\n" + pr + "\n" + sequence + "\n" + digest
//             encoded as unpadded base64url (86 characters).
// The custodian's public key is a pinned trusted input of the run. The owner supplies it with its
// SHA-256 fingerprint (of the 32 raw key bytes) on the distribution card, the launcher records both
// in run.json, and the bridge refuses a token without a valid signature by exactly that key.
//
// The bridge keeps one high-water mark per repository and PR in a fixed, operator-configured mark
// directory (outside both checkouts, the evidence tree and the store), keyed by the directory's real
// path. Publication refuses a sequence below the mark or the mark's sequence with other content
// before the App key is used. With no mark it refuses unless the launcher recorded an explicit
// first-run declaration (firstInventory) in run.json, and a first-run declaration is refused once a
// mark exists. The mark is raised under an exclusive per-PR lock after the store matched the token.
// Publication takes the same lock again before its final exact check and keeps it until the POST has
// returned or failed, so no other run can raise the mark between that check and the POST. Just before
// the POST, and twice in Ready, the mark must hold exactly the presented token. Ready never takes or
// removes the lock and refuses while any entry exists at the lock path.
//
// TRUST ASSUMPTION. The signature proves that the custodian issued the token, not that it is their
// latest one. A token has no expiry and is not bound to a head. Not detected locally: a custodian who
// signs a stale or wrong inventory; a deleted or moved mark combined with an old signed token on a run
// declared as first (after a mark reset any old signed token replays); an older saved copy of the mark
// restored together with an old signed token, which needs no first-run declaration (its signal is a
// previous sequence below the last P in the custodian's log); a newer token that the custodian issued
// but never gave to the bridge; an operator who pins a key other than the card's. The fingerprint check
// binds the key only to the value the operator typed, so the card's fingerprint must reach the
// auditor through a channel the operator does not control.
// run.json is written by the operator and nothing signs it. The bridge therefore publishes the
// inventory sequence and digest, the key fingerprint, the first-run declaration, the previous sequence
// and the mark id in the check-run output (free-app-gate.mjs, checkSummary). The custodian and the
// auditor compare that output on GitHub with the card and the custodian's own signing log. A
// first-inventory=true they did not agree to, or a sequence below their log, is the only signal of a
// replay. Operator-held state alone never establishes freshness.
const token = /^(0|[1-9][0-9]{0,8}):([a-f0-9]{64}):([A-Za-z0-9_-]{86})$/;
const spkiPrefix = Buffer.from('302a300506032b6570032100','hex');

export function parseInventory(value) {
  const m = typeof value==='string' ? token.exec(value) : null;
  assert(m, 'signed inventory token missing or malformed');
  return {sequence:Number(m[1]),digest:m[2],signature:m[3]};
}

export function inventoryDigest(pr, sequence, files) {
  return sha(JSON.stringify({schemaVersion:'g1-inventory-2',pr:Number(pr),sequence,files}));
}

// The exact bytes the custodian signs.
export function inventoryMessage(repository, pr, sequence, digest) {
  return Buffer.from('aip-g1-inventory-2\n'+repository+'\n'+Number(pr)+'\n'+sequence+'\n'+digest,'utf8');
}

// Ed25519 public keys of small order accept forged signatures: under the identity key the signature
// R = identity, S = 0 verifies for every message in Node/OpenSSL. Blocklist as in libsodium's
// ge25519_has_small_order: the points of order 1, 2, 4 and 8 and the non-canonical encodings y = p and
// y = p + 1, compared with the sign bit cleared, so all 14 encodings are refused. Keep this list
// identical to the one in live-run/custodian-inventory.mjs (custodian.test.mjs compares them).
const smallOrder = [
  '0000000000000000000000000000000000000000000000000000000000000000', // y = 0, order 4
  '0100000000000000000000000000000000000000000000000000000000000000', // y = 1, identity
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', // order 8
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a', // order 8
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // y = p - 1, order 2
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // y = p, non-canonical 0
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // y = p + 1, non-canonical 1
];

export function smallOrderKey(raw) {
  const masked = Buffer.from(raw);
  masked[31] &= 0x7f;
  return smallOrder.includes(masked.toString('hex'));
}

// Canonical base64 of the 32 raw Ed25519 public key bytes. The fingerprint is SHA-256 of those bytes.
export function custodianKey(value) {
  assert(typeof value==='string' && /^[A-Za-z0-9+/]{43}=$/.test(value), 'custodian key malformed');
  const raw = Buffer.from(value,'base64');
  assert(raw.length===32 && raw.toString('base64')===value, 'custodian key malformed');
  assert(!smallOrderKey(raw), 'custodian key has small order');
  return {sha256:sha(raw),key:createPublicKey({format:'der',type:'spki',key:Buffer.concat([spkiPrefix,raw])})};
}

// The run's pinned freshness inputs. first is the launcher's recorded first-run declaration.
export function inventoryTrust({repository, pr, key, keySha256, markDirectory, first=false}) {
  assert(typeof repository==='string' && /^[-A-Za-z0-9]+\/[-A-Za-z0-9._]+$/.test(repository), 'invalid repository');
  assert(/^[1-9][0-9]*$/.test(String(pr)), 'invalid PR');
  const pinned = custodianKey(key);
  assert(hex.test(keySha256) && pinned.sha256===keySha256, 'custodian key differs from the pinned fingerprint');
  assert(typeof markDirectory==='string' && isAbsolute(markDirectory), 'inventory mark directory must be absolute');
  const root = realpathSync.native(markDirectory);
  assert(statSync(root).isDirectory(), 'inventory mark directory missing');
  const markFile = join(root, repository.replace('/','__')+'.pr-'+Number(pr)+'.inventory-mark.json');
  return Object.freeze({repository, pr:Number(pr), key:pinned.key, keySha256:pinned.sha256, root, markFile,
    markId:sha(markFile), first:first===true});
}

export function verifyInventory(trust, inventory) {
  const inv = parseInventory(inventory);
  const signature = Buffer.from(inv.signature,'base64url');
  const signed = verify(null,inventoryMessage(trust.repository,trust.pr,inv.sequence,inv.digest),trust.key,signature);
  assert(signature.length===64 && signature.toString('base64url')===inv.signature && signed,
    'inventory signature invalid');
  return inv;
}

// Fails closed: anything but a missing file (a link, a directory, an unreadable or torn mark) stops.
function readMark(trust) {
  let info;
  try {
    info = lstatSync(trust.markFile);
  } catch (err) {
    if (err.code==='ENOENT') return null;
    throw err;
  }
  assert(!info.isSymbolicLink() && info.isFile() && info.nlink===1 && info.size<=2048,
    'inventory mark is not a plain file');
  const mark = JSON.parse(readFileSync(trust.markFile,'utf8'));
  assert(mark.schemaVersion==='g1-inventory-mark-2' && mark.repository===trust.repository && mark.pr===trust.pr &&
    mark.keySha256===trust.keySha256 && Object.keys(mark).length===5, 'malformed inventory mark');
  return {...verifyInventory(trust,mark.inventory),inventory:mark.inventory};
}

// mode 'start': before the App key and again under the lock. mode 'exact': Ready, and just before the POST.
export function checkFreshness(trust, inventory, mode='start') {
  const inv = verifyInventory(trust,inventory);
  const mark = readMark(trust);
  if (mode==='exact') {
    // Ready never moves the mark. A green evaluated under an older inventory is not ready.
    assert(mark?.sequence === inv.sequence && mark.digest === inv.digest, 'inventory is not the latest recorded');
    return mark;
  }
  assert(mode==='start', 'unknown freshness mode');
  if (!mark) {
    assert(trust.first, 'no inventory mark: only a run declared as first may start one');
    return null;
  }
  assert(!trust.first, 'first run declared but an inventory mark exists');
  assert(inv.sequence >= mark.sequence, 'stale inventory sequence');
  assert(inv.sequence!==mark.sequence || inv.digest===mark.digest, 'inventory sequence reused with other content');
  return mark;
}

function lockPathOccupied(lock) {
  try {
    lstatSync(lock);
  } catch (err) {
    if (err.code!=='ENOENT') throw err;
    return false;
  }
  return true;
}

// The two refusals a held lock produces. The bridge prints a fixed hint for both (free-app-gate.mjs).
export const lockRefusal = /^inventory mark (lock path is occupied|is locked by another run)/;

// Exclusive per-PR lock at <mark file>.lock, shared by the mark update and the publication window.
// Returns the release function. A lock left by a crashed run is not broken automatically (see RUNBOOK).
export function holdInventoryLock(trust) {
  const lock = trust.markFile+'.lock';
  // Refuse any existing entry, links included. On Windows an exclusive create follows a dangling
  // link or junction and creates its target.
  const occupied = lockPathOccupied(lock);
  assert(!occupied, 'inventory mark lock path is occupied');
  let held;
  try {
    held = openSync(lock,'wx');
  } catch (err) {
    assert(err.code!=='EEXIST', 'inventory mark is locked by another run');
    throw err;
  }
  const release = () => {
    closeSync(held);
    rmSync(lock);
  };
  try {
    // Lets the operator show that no process with this id and start time still runs (RUNBOOK).
    writeSync(held, JSON.stringify({pid:process.pid,startedAt:new Date(performance.timeOrigin).toISOString()})+'\n');
  } catch (err) {
    release();
    throw err;
  }
  return release;
}

// Ready is read-only: it never takes or removes the lock, and refuses while any entry is at its path.
export function assertUnlocked(trust) {
  assert(!lockPathOccupied(trust.markFile+'.lock'), 'inventory mark is locked by another run');
}

// Under the lock: re-check, unique temporary file, fsync, atomic rename. Never lowers the mark.
// The publication window after this call is covered by a second hold in free-app-gate.mjs.
export function recordFreshness(trust, inventory) {
  const release = holdInventoryLock(trust);
  try {
    const inv = verifyInventory(trust,inventory);
    const previous = checkFreshness(trust,inventory,'start');
    if (!previous || inv.sequence>previous.sequence) {
      const temporary = trust.markFile+'.'+process.pid+'.'+randomBytes(8).toString('hex')+'.tmp';
      const out = openSync(temporary,'wx');
      try {
        writeSync(out, JSON.stringify({schemaVersion:'g1-inventory-mark-2',repository:trust.repository,pr:trust.pr,
          keySha256:trust.keySha256,inventory})+'\n');
        fsyncSync(out);
      } finally {
        closeSync(out);
      }
      try {
        renameSync(temporary,trust.markFile);
      } catch (err) {
        rmSync(temporary,{force:true});
        throw err;
      }
      // The directory is not fsynced after the rename: a power loss can still revert to the previous
      // mark, which then behaves like a restored older copy (see TRUST ASSUMPTION).
    }
    return {sequence:inv.sequence,previous:previous ? previous.sequence : null};
  } finally {
    release();
  }
}

// Exported for the tests only; attachRejections is the one caller.
export function validate(r, policy, subject, now) {
  const user = policy.approvers.find(a=>a.id===r.approverId);
  if (!user) throw Error('AUTH-UNKNOWN-APPROVER');
  const key = user.keys.find(k=>k.keyId===r.keyId);
  if (!key) throw Error('AUTH-UNKNOWN-KEY');
  assert(key.algorithm==='ed25519' && user.platformIds.length===1);
  const raw = Buffer.from(key.publicKey,'base64');
  assert(raw.length===32 && raw.toString('base64')===key.publicKey);
  // Anyone can forge a signature under a small-order key, and whether crypto.verify accepts the
  // forgery depends on the OpenSSL build. The verifier refuses such a key with the same code.
  if (smallOrderKey(raw)) throw Error('AUTH-MALFORMED-KEY');
  const publicKey = createPublicKey({format:'der',type:'spki',
    key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'), raw])});
  const message = Buffer.from('AIP-G1-APPROVAL\0'+fields.map(k=>r[k]+'\n').join(''));
  const sig = Buffer.from(r.signature,'base64');
  if (sig.length!==64 || sig.toString('base64')!==r.signature ||
      !verify(null,message,publicKey,sig)) throw Error('AUTH-BAD-SIGNATURE');
  if (r.changeId!==subject.changeId) throw Error('AUTH-WRONG-CHANGE');
  const gate = subject.gates.find(g=>g.gateId===r.gateId);
  if (!gate) throw Error('wrong-gate');
  if (r.policyDigest!==subject.policyDigest) return 'AUTH-STALE-POLICY';
  if (r.subjectDigest!==gate.subjectDigest) return 'AUTH-STALE-SUBJECT';
  const issued = instant(r.issuedAt), expires = instant(r.expiresAt);
  if (expires-issued>BigInt(policy.approvalMaxAgeDays ?? 30)*86400000000000n) return 'AUTH-WINDOW-TOO-LONG';
  if (now<issued) return 'AUTH-NOT-YET-VALID';
  if (now>=expires) return 'AUTH-EXPIRED';
  const {changeId,gateId,decision,subjectDigest,policyDigest,issuedAt,reason} = r;
  return {platformId:user.platformIds[0],changeId,gateId,decision,subjectDigest,policyDigest,issuedAt,reason};
}

export function checkInventory(dir, pr, excluded, inventory, trust, mode='start') {
  assert(trust?.pr===Number(pr), 'inventory trust inputs missing');
  const inv = verifyInventory(trust,inventory);
  const store = readStore(dir,pr,excluded);
  // The mark lives in neither checkout, the evidence tree nor the store, and the store not under it.
  for (const p of [...excluded,store.root]) assert(outside(trust.root,realpathSync.native(p)), 'mark directory inside a checkout or the store');
  assert(outside(store.root,trust.root), 'store inside the mark directory');
  // Append-only: every stored file raised the sequence by at least one.
  assert(inv.sequence>=store.files.length, 'inventory sequence below record count');
  assert.equal(inventoryDigest(pr,inv.sequence,store.files),inv.digest,'retention inventory mismatch');
  checkFreshness(trust,inventory,mode);
  return {...store,sha256:inv.digest,sequence:inv.sequence};
}

export function attachRejections({dir,inventory,pr,head,trusted,evidence,verifier,trust}) {
  const file = join(evidence,'request.json');
  const request = JSON.parse(readFileSync(file));
  assert(!('attestations' in request) && request.phase==='merge');
  const store = checkInventory(dir,pr,[head,trusted,request.repoRoot,evidence],inventory,trust);
  const freshness = recordFreshness(trust,inventory);
  const entries = [], findings = [];
  if (store.records.length) {
    const policyBytes = readFileSync(request.policy);
    const policy = JSON.parse(policyBytes);
    const subject = JSON.parse(execFileSync(verifier,['--json','gate','subject',file],
      {encoding:'utf8',timeout:30000})).data;
    assert(subject.phase==='merge' && subject.policyDigest===sha(policyBytes) &&
      subject.changeId===basename(request.change) && subject.gates.length);
    store.records.forEach((r,index)=>{
      const value = validate(r,policy,subject,instant(request.now));
      if (typeof value==='string') findings.push({index,code:value});
      else entries.push(value);
    });
  }
  const report = {status:'checked',sha256:store.sha256,sequence:store.sequence,
    previousSequence:freshness.previous,markId:trust.markId,count:entries.length,findings};
  writeFileSync(join(evidence,'retained-report.json'),JSON.stringify(report)+'\n',{flag:'wx'});
  if (entries.length) {
    const attested = {schemaVersion:'g1-attestations-1',source:'pilot-retained-rejections',entries};
    writeFileSync(join(evidence,'retained.json'),JSON.stringify(attested)+'\n',{flag:'wx'});
    request.attestations = 'retained.json';
    writeFileSync(file,JSON.stringify(request)+'\n');
  }
  return report;
}

// Fail closed if a previously verified objection cannot be represented by this engine.
export function permitPublication(report, verdict) {
  if (report.count) {
    assert(verdict.result==='blocked' && verdict.codes.includes('GATE-REJECTED'),'retained rejection not enforced');
  }
  return true;
}
