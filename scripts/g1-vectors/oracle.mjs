// Run with Node 24: node scripts/g1-vectors/oracle.mjs
// Scope: canonical-frames.json and suite.json overlays on the walkthrough. The block below covers the
// first 17 published cases; the added cases get a verdict from oracle-verdict.mjs at the end.
// Inputs taken as given: Git trees, path list, default tier for the two order paths,
// external source citations and fixture public keys. No key custody, schema,
// provider, role/quorum, lifecycle semantics, policy floors or full verdict oracle.
// The foreign-record case has no signature expectation. No strict-results input.
// Independent checks of the published examples, not an implementation of the gate.
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { evaluate, evaluateEvent } from './oracle-verdict.mjs';

const root = resolve(import.meta.dirname, '../..');
const dir = join(root, 'protocol/governance/g1/vectors');
const json = path => JSON.parse(readFileSync(join(dir, path)));
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const lines = fields => fields.join('\n')+'\n';
const byBytes = (a,b) => Buffer.compare(Buffer.from(a), Buffer.from(b));
const statement = a => Buffer.from('AIP-G1-APPROVAL\0'+lines([a.schemaVersion,a.changeId,
  a.gateId,a.decision,a.subjectDigest,a.policyDigest,a.approverId,a.keyId,a.issuedAt,a.expiresAt,a.reason]));
function signed(a, raw) {
  const x = Buffer.from(raw, 'base64');
  assert.equal(x.length,32);
  const key = createPublicKey({format:'jwk',key:{kty:'OKP',crv:'Ed25519',x:x.toString('base64url')}});
  return verify(null, statement(a), key, Buffer.from(a.signature,'base64'));
}
const event = e => lines(['AIP-G1-EVENT',[e.seq,e.type,e.stage,e.actor.kind,e.actor.id,e.actor.tool,
  e.at,e.to?.kind,e.to?.id,e.to?.tool,e.target,e.reason,e.deliverableSha256,e.prev].join('\t')]);
const subject = (change,gate,items) => lines(['AIP-G1-SUBJECT',change,gate,
  ...Object.keys(items).sort(byBytes).map(k=>k+'\t'+items[k])]);
const decisions = ds => hash(lines(['AIP-G1-DECISIONS',...ds.toSorted((a,b)=>byBytes(a.id,b.id))
  .map(d=>[d.id,d.kind,d.stage,d.status,hash(d.text),hash(d.resolution??'')].join('\t'))]));

const frames = json('canonical-frames.json');
assert.equal(Object.keys(frames).length,9);
for(const kind of ['agent','human','strict']) {
  const a=frames[kind+'-approval'], e=frames[kind+'-event'], s=frames[kind+'-subject'];
  for(const [f,bytes] of [[e,event(e.input)],[s,subject(s.changeId,s.gateId,s.items)],[a,statement(a.approval)]]) {
    assert.equal(Buffer.from(bytes).toString('base64'),f.bytesBase64,kind);
    if(f!==a) assert.equal(hash(bytes),f.sha256);
  }
  assert.equal(a.approval.subjectDigest,s.sha256);
  assert(signed(a.approval,a.publicKey));
}

// Only the published stage dependencies, ordinary order paths and default risk are used here.
function digestFor(gate,change,policy,tree,deliverables) {
  const items = {};
  function bind(stage) {
    items['deliverable:'+stage.id]=deliverables[stage.id];
    for(const id of stage.dependsOn) bind(policy.stages.find(s=>s.id===id));
  }
  if(gate===policy.finalGate.id) {
    for(const stage of policy.stages) bind(stage);
    const ordinary = tree.changedPaths.map(p=>p.path).filter(p=>!p.startsWith('.ai/changes/'+change.changeId+'/'));
    assert.deepEqual(ordinary,['src/orders/export.go','src/orders/service.go']);
    assert(!change.riskOverride && !change.declaredRisk);
    Object.assign(items,{base:tree.baseCommit,tree:tree.contentTree,policy:change.policy.sha256,
      risk:policy.risk.default,decisions:decisions(change.decisions)});
  } else {
    const stage = policy.stages.find(s=>s.gate.id===gate);
    bind(stage);
    if(stage.subject==='tree') Object.assign(items,{base:tree.baseCommit,tree:tree.contentTree});
    const ds=change.decisions.filter(d=>d.stage===stage.id);
    if(ds.length) items['decisions:'+stage.id]=decisions(ds);
    const events=change.events.filter(e=>e.stage===stage.id);
    items['events:'+stage.id]=hash(lines(['AIP-G1-EVENTS',stage.id,...events.map(e=>hash(event(e)))]));
  }
  return hash(subject(change.changeId,gate,items));
}

const suite=json('suite.json');
const published=['agent-contribution','human-contribution','unknown-version','invalid-schema','missing-approval',
  'invalid-signature','different-change-approval','contributor-self-approval','stale-approval','failed-required-check',
  'missing-required-check','stale-required-check','invalid-transition-history','weakened-parent-policy',
  'strict-quorum-early','strict-quorum-late','strict-attested-order-unproven'];
assert.deepEqual(suite.cases.slice(0,17).map(c=>c.name),published);
let subjects=0, signatures=0, invalid=0, broken=0;
for(const c of suite.cases.slice(0,17)) {
  const files={...suite.base,...c.files};
  const folder='head/.ai/changes/chg-0042/';
  const change=json(files[folder+'change.json']), policy=json(files['trusted/policy.json']);
  assert.equal(hash(readFileSync(join(dir,files['trusted/policy.json']))),change.policy.sha256);
  const deliverables={};
  for(const {stage,deliverable} of change.stages) {
    const bytes=readFileSync(join(root,'examples/g1-walkthrough',folder,deliverable.path));
    assert.equal(hash(bytes),deliverable.sha256);
    deliverables[stage]=hash(bytes);
  }
  let prev='0'.repeat(64), intact=true;
  for(const e of change.events) {
    if(prev!==e.prev) intact=false;
    prev=hash(event(e));
  }
  assert.equal(intact,!c.findings?.some(f=>f.code==='LIF-EVENT-INVALID' && f.detail==='prev'),c.name);
  if(!intact) broken++;
  for(const [gate,expected] of Object.entries(c.subjects??{})) {
    const actual=digestFor(gate,change,policy,json(files['subject.json']),deliverables);
    assert.equal(actual,expected,c.name+' '+gate);
    subjects++;
  }
  for(const [name,path] of Object.entries(files)) {
    if(!path || !name.startsWith(folder+'approvals/')) continue;
    const a=json(path), user=policy.approvers.find(u=>u.id===a.approverId);
    const key=user.keys.find(k=>k.keyId===a.keyId);
    const valid=signed(a,key.publicKey);
    const bad=c.notices?.some(n=>n.code==='AUTH-BAD-SIGNATURE' && n.gateId===a.gateId);
    if (c.name==='different-change-approval' && a.gateId==='g-final') {
      // This case specifies a foreign record, not an expected signature result.
      assert.notEqual(a.changeId,change.changeId);
      console.log('foreign approval signature (observation only): '+valid);
      continue;
    }
    assert.equal(a.changeId,change.changeId);
    assert.equal(valid,!bad,c.name+' '+a.gateId);
    if(c.subjects) assert.equal(a.subjectDigest,c.subjects[a.gateId]);
    signatures++;
    if(!valid) invalid++;
  }
}
assert.equal(subjects,12);
assert.equal(signatures,68);
assert.equal(invalid,1);
assert.equal(broken,1);
console.log(JSON.stringify({frames:9, cases:17, subjects, signatures, invalid, broken}));

// Added cases (18 on): an independent verdict per case from oracle-verdict.mjs, compared with the
// declared expectations. A code ending in "*" names a family, as in the runner.
const walkthrough=join(root,'examples/g1-walkthrough');
function tree(c) {
  const files=new Map();
  (function walk(rel) {
    for(const e of readdirSync(join(walkthrough,rel),{withFileTypes:true})) {
      const p=rel?rel+'/'+e.name:e.name;
      if(e.isDirectory()) walk(p); else files.set(p,readFileSync(join(walkthrough,p)));
    }
  })('');
  for(const [p,src] of Object.entries({...suite.base,...c.files})) {
    if(src===null) files.delete(p); else files.set(p,readFileSync(join(dir,src)));
  }
  return files;
}
const same=(got,want)=>(want.code.endsWith('*')?got.code.startsWith(want.code.slice(0,-1)):got.code===want.code) &&
  ['gateId','stage','detail','ref','path'].every(k=>want[k]===undefined||got[k]===want[k]);
let added=0, passes=0;
for(const c of suite.cases.slice(17)) {
  const r=evaluate(tree(c)), at=c.name;
  assert.equal(r.result,c.result,at+' result '+JSON.stringify(r.codes));
  assert.equal(r.result==='pass'?0:4,c.exit,at);
  for(const f of c.findings??[]) assert(r.findings.some(g=>same(g,f)),at+' finding '+JSON.stringify(f)+' got '+JSON.stringify(r.findings));
  for(const f of c.notices??[]) assert(r.notices.some(g=>same(g,f)),at+' notice '+JSON.stringify(f)+' got '+JSON.stringify(r.notices));
  if(c.codes) assert.deepEqual(r.codes,c.codes,at);
  if(c.tier) assert.equal(r.tier,c.tier,at);
  for(const g of c.gates??[]) {
    const got=r.gates.find(x=>x.gateId===g.gateId);
    assert(got,at+' gate '+g.gateId);
    for(const k of ['mode','status','returns']) if(g[k]!==undefined) assert.equal(got[k],g[k],at+' '+g.gateId+' '+k);
  }
  for(const [g,d] of Object.entries(c.subjects??{})) assert.equal(r.subjects[g],d,at+' subject '+g);
  if(c.status) {
    assert(r.status,at+' status');
    assert.equal(r.status.exit,c.status.exit,at+' status exit');
    assert.equal(r.status.valid,c.status.valid,at+' status valid');
    for(const s of c.status.stages??[]) {
      const got=r.status.stages.find(x=>x.stage===s.stage);
      assert(got,at+' status stage '+s.stage);
      for(const k of ['state','order']) if(s[k]!==undefined) assert.equal(got[k],s[k],at+' status '+s.stage+' '+k);
    }
  }
  if(c.event) {
    const e=evaluateEvent(tree(c),c.event.request);
    assert.equal(e.exit,c.event.exit,at+' event exit '+JSON.stringify(e.findings));
    assert.equal(e.legal,c.event.legal,at+' event legal');
    for(const f of c.event.findings??[]) assert(e.findings.some(g=>same(g,f)),at+' event finding '+JSON.stringify(f)+' got '+JSON.stringify(e.findings));
  }
  added++; if(r.result==='pass') passes++;
}
console.log(JSON.stringify({added, passes, blocked:added-passes}));
