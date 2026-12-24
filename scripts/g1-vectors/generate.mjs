// Run with Node 24 from the repository root: node scripts/g1-vectors/generate.mjs
//
// Generates the G1 vectors that follow the first 17 published cases of suite.json. The first 17
// case objects, their fixtures and their strict-results.json lines are never read for writing,
// rewritten or removed: this script only replaces the cases after them and the fixture directories
// named after those cases.
//
// Expectations are written by hand below, each from the specification clause named in the case
// description; nothing here runs or reads the Go verifier. The script computes only what a vector
// needs as input bytes: event chains, subject digests for approvals, and Ed25519 signatures.
//
// TEST-ONLY KEYS. Cases of the "signed" world use a trusted policy whose approver keys are derived
// at generation time from fixed public seeds, SHA-256("aip-g1-vectors-test-only:" + name), the same
// practice as internal/g1/g1test. They are published test keys: anyone can sign with them, so they
// must never appear in a real policy. No private key is written to disk.
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');
const vdir = join(root, 'protocol/governance/g1/vectors');
const walk = join(root, 'examples/g1-walkthrough');
const ORIGINAL = 17;
const CH = 'head/.ai/changes/chg-0042/';
const COPILOT = 'head/.github/copilot-instructions.md';
const HEAD_POLICY = 'head/.ai/standards/aip-governance.yaml';

const sha = b => createHash('sha256').update(b).digest('hex');
const lines = f => f.join('\n') + '\n';
const byBytes = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b));
const clone = x => structuredClone(x);
function canon(v) {
  if (Array.isArray(v)) return v.map(canon);
  if (v && typeof v === 'object') return Object.fromEntries(Object.keys(v).sort().filter(k => v[k] !== undefined).map(k => [k, canon(v[k])]));
  return v;
}
const ser = v => JSON.stringify(canon(v));
const fixture = p => readFileSync(join(vdir, p), 'utf8');
const walkFile = p => readFileSync(join(walk, p), 'utf8');

// ---- keys (test-only, see header) ----
function testKey(name) {
  const seed = createHash('sha256').update('aip-g1-vectors-test-only:' + name).digest();
  return createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
}
// The identity point's encoding: a small-order key under which R = identity, S = 0 verifies for every message.
const SMALL_ORDER_IDENTITY = 'AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const publicB64 = name => Buffer.from(createPublicKey(testKey(name)).export({ format: 'jwk' }).x, 'base64url').toString('base64');

// ---- canonical bytes (§2.3, §2.7, §3) ----
const statement = a => Buffer.from('AIP-G1-APPROVAL\0' + lines([a.schemaVersion, a.changeId, a.gateId, a.decision,
  a.subjectDigest, a.policyDigest, a.approverId, a.keyId, a.issuedAt, a.expiresAt, a.reason]));
const eventLine = e => lines(['AIP-G1-EVENT', [e.seq, e.type, e.stage, e.actor.kind, e.actor.id, e.actor.tool ?? '',
  e.at, e.to?.kind ?? '', e.to?.id ?? '', e.to?.tool ?? '', e.target ?? '', e.reason ?? '', e.deliverableSha256 ?? '', e.prev].join('\t')]);
const decisionsDigest = ds => sha(lines(['AIP-G1-DECISIONS', ...ds.toSorted((a, b) => byBytes(a.id, b.id))
  .map(d => [d.id, d.kind, d.stage, d.status, sha(d.text), sha(d.resolution ?? '')].join('\t'))]));

// ---- base documents ----
const base = {
  policy: JSON.parse(fixture('fixtures/base/trusted__policy.json')),
  change: JSON.parse(fixture('fixtures/base/.ai__changes__chg-0042__change.json')),
  subject: JSON.parse(fixture('fixtures/base/subject.json')),
  request: JSON.parse(fixture('fixtures/base/request.json')),
  checks: JSON.parse(walkFile('checks.json')),
  adapter: fixture('fixtures/base/.github__copilot-instructions.md'),
  approvals: Object.fromEntries(['analysis', 'design', 'final', 'review'].map(g =>
    [`${CH}approvals/g-${g}-approver-one.json`, fixture(`fixtures/base/.ai__changes__chg-0042__approvals__g-${g}-approver-one.json`)])),
};
for (const [k, f] of [['policy', 'fixtures/base/trusted__policy.json'], ['change', 'fixtures/base/.ai__changes__chg-0042__change.json'],
  ['subject', 'fixtures/base/subject.json'], ['request', 'fixtures/base/request.json']]) {
  if (ser(base[k]) !== fixture(f).replace(/\n$/, '')) throw new Error('base fixture is not in canonical form: ' + f);
}
const BASE_P = sha(fixture('fixtures/base/trusted__policy.json'));
const HEAD_YAML = walkFile(HEAD_POLICY);
const H = sha(HEAD_YAML);
const withDigest = (text, d) => text.replace(/aip-policy-digest: [0-9a-f]{64}/, 'aip-policy-digest: ' + d);
// A non-weakening organization layer: the published weakened parent without its extra protected path.
const neutralParent = (() => {
  const p = JSON.parse(fixture('fixtures/weakened-parent-policy/trusted__parent.json'));
  p.protectedPaths = p.protectedPaths.filter(x => x !== 'src/orders/');
  return p;
})();

// The trusted policy of the signed world: the base policy with test-only approver keys and a
// third approver that holds neither risk-authority nor policy-owner.
function signedPolicy() {
  const p = clone(base.policy);
  const roles = ['design-authority', 'change-authority', 'security-authority'];
  p.approvers = [
    { id: 'approver-one', roles: [...roles.slice(0, 2), 'security-authority', 'risk-authority', 'policy-owner'] },
    { id: 'approver-two', roles },
    { id: 'approver-three', roles },
  ].map(a => ({ ...a, keys: [{ algorithm: 'ed25519', keyId: 'k1', publicKey: publicB64(a.id) }], platformIds: ['github:' + a.id] }));
  return p;
}

// ---- actors and events ----
const A = { id: 'claude-session-0042-a', kind: 'agent', tool: 'claude-code' };
const B = { id: 'claude-session-0042-b', kind: 'agent', tool: 'claude-code' };
const C = { id: 'claude-session-0042-c', kind: 'agent', tool: 'claude-code' };
const CX = { id: 'codex-task-7781', kind: 'agent', tool: 'codex' };
const CP = { id: 'copilot-review-311', kind: 'agent', tool: 'copilot' };
const IL = { id: 'ilker', kind: 'human' };
const E = (type, stage, actor, at, x = {}) => ({ type, stage, actor, at, ...x });
// Published events keep their recorded deliverableSha256; a new submit without one gets the file digest.
const baseEvents = () => base.change.events.map(({ seq, prev, ...e }) => clone(e));
const tail = (from) => baseEvents().slice(from);   // base events from a 0-based index on
const T = (day, hms) => `2026-12-${day}T${hms}Z`;
const plus = (iso, s) => new Date(Date.parse(iso) + s * 1000).toISOString().replace('.000Z', 'Z');

// ---- context ----
function deliverableText(ctx, stageId) {
  const entry = ctx.change.stages.find(s => s.stage === stageId);
  if (!entry) return undefined;
  const p = CH + entry.deliverable.path;
  if (p in ctx.files) return ctx.files[p] ?? undefined;
  try { return walkFile(p); } catch { return undefined; }
}
function setProducer(ctx, stage, actor) { ctx.change.stages.find(s => s.stage === stage).producer = clone(actor); }
function setPaths(subject, add = [], remove = []) {
  const merge = list => [...list.filter(p => !remove.includes(p.path) && !add.some(a => a.path === p.path)), ...add]
    .sort((a, b) => byBytes(a.path, b.path));
  subject.changedPaths = merge(subject.changedPaths);
  const last = subject.commits.at(-1);
  last.changedPaths = merge(last.changedPaths);
}

function rechain(ctx) {
  let prev = '0'.repeat(64);
  ctx.change.events = ctx.change.events.map((e, i) => {
    const out = { ...e, seq: e._seq ?? i + 1, prev };
    delete out._seq;
    if (out.type === 'submit' && out.deliverableSha256 === undefined) out.deliverableSha256 = sha(deliverableText(ctx, out.stage));
    prev = sha(eventLine(out));
    return out;
  });
}

function dependsClosure(policy, id, seen = new Set()) {
  for (const d of policy.stages.find(s => s.id === id).dependsOn) if (!seen.has(d)) { seen.add(d); dependsClosure(policy, d, seen); }
  return seen;
}
function eventsDigest(ctx, stageId) {
  const deps = dependsClosure(ctx.policy, stageId);
  const concerning = ctx.change.events.filter(e => e.stage === stageId ||
    (e.type === 'return' && (e.target === stageId || deps.has(e.target))) || (e.type === 'reopen' && deps.has(e.stage)));
  return sha(lines(['AIP-G1-EVENTS', stageId, ...concerning.map(e => sha(eventLine(e)))]));
}
function subjectDigest(ctx, gateId) {
  const { policy, change, subject } = ctx;
  const items = {};
  const bind = id => { items['deliverable:' + id] = sha(deliverableText(ctx, id) ?? ''); };
  if (gateId === policy.finalGate.id) {
    for (const s of policy.stages) bind(s.id);
    Object.assign(items, { base: subject.baseCommit, tree: subject.contentTree, decisions: decisionsDigest(change.decisions),
      risk: ctx.tier, policy: ctx.policyDigest });
    ctx.parents.forEach((text, n) => { items['layer:' + n] = sha(text); });
  } else if (gateId === 'risk-override') {
    Object.assign(items, { tier: change.riskOverride.tier, 'reason-sha256': sha(change.riskOverride.reason),
      base: subject.baseCommit, tree: subject.contentTree });
  } else {
    const stage = policy.stages.find(s => s.gate.id === gateId);
    bind(stage.id);
    for (const d of dependsClosure(policy, stage.id)) bind(d);
    items['events:' + stage.id] = eventsDigest(ctx, stage.id);
    if (stage.subject === 'tree') Object.assign(items, { base: subject.baseCommit, tree: subject.contentTree });
    const ds = change.decisions.filter(d => d.stage === stage.id);
    if (ds.length) items['decisions:' + stage.id] = decisionsDigest(ds);
  }
  return sha(lines(['AIP-G1-SUBJECT', change.changeId, gateId,
    ...Object.keys(items).sort(byBytes).map(k => k + '\t' + items[k])]));
}

function approval(ctx, gateId, approverId, o = {}) {
  const a = {
    schemaVersion: 'g1-approval-1', changeId: ctx.change.changeId, gateId, decision: o.decision ?? 'approve',
    subjectDigest: o.subjectDigest ?? subjectDigest(ctx, gateId), policyDigest: ctx.policyDigest, approverId,
    keyId: o.keyId ?? 'k1', issuedAt: o.issuedAt ?? T('09', '12:00:00'), expiresAt: o.expiresAt ?? T(10, '12:00:00'),
    reason: o.reason ?? 'Reviewed the public vector.',
  };
  a.signature = sign(null, statement(a), testKey(o.key ?? approverId)).toString('base64');
  return ser(a);
}
const attest = (platformId, gateId, o = {}) => ({ platformId, changeId: o.changeId ?? 'chg-0042', gateId,
  decision: o.decision ?? 'approve', subjectDigest: o.subjectDigest ?? '@' + gateId, policyDigest: o.policyDigest ?? '@policy',
  issuedAt: o.issuedAt ?? T('09', '12:00:00'), reason: o.reason ?? 'Reviewed in the pull request.' });

const DEFAULT_SIGN = {
  low: [['g-analysis', 'approver-one'], ['g-review', 'approver-one'], ['g-final', 'approver-one']],
  medium: [['g-analysis', 'approver-one'], ['g-design', 'approver-one'], ['g-review', 'approver-one'], ['g-final', 'approver-one']],
  high: [...['g-analysis', 'g-design', 'g-develop', 'g-review', 'g-qa', 'g-security'].flatMap(g => [[g, 'approver-two'], [g, 'approver-three']]),
    ['g-final', 'approver-one'], ['g-final', 'approver-two']],
};

// ---- findings shorthand ----
const F = (code, x = {}) => ({ code, ...x });
const GAM = g => F('GATE-APPROVALS-MISSING', { gateId: g });
const blocked = (findings, x = {}) => ({ exit: 4, result: 'blocked', findings, ...x });
const pass = (x = {}) => ({ exit: 0, result: 'pass', codes: [], ...x });
const approvalFile = g => `${CH}approvals/${g}-approver-one.json`;
const INVALID_LOG = { exit: 4, valid: false };
const ORDER_VIOLATED = { exit: 0, valid: true, stages: [{ stage: 'analysis', order: 'violated' }, { stage: 'design', order: 'violated' }, { stage: 'develop', order: 'not-applicable' }] };
const editApproval = (ctx, g, edit) => { const a = JSON.parse(base.approvals[approvalFile(g)]); edit(a); ctx.files[approvalFile(g)] = ser(a); };

// ---- cases ----
// Each case: name, clause (cited in the description), what (the input defect), world ('base' keeps the
// published signed approvals; 'signed' re-signs with test-only keys), build(ctx), post(ctx), expect.
const cases = [
  // §10.1
  { name: 'stage-entry-missing', clause: '§10.1, §5 step 7', what: 'the change record has no entry for the qa stage',
    build: c => { c.change.stages = c.change.stages.filter(s => s.stage !== 'qa'); }, expect: blocked([F('STG-MISSING', { stage: 'qa' })]) },
  { name: 'deliverable-file-missing', clause: '§10.1, §5 step 7', what: 'the qa deliverable file is absent from the change directory',
    build: c => { c.files[CH + 'qa.md'] = null; }, expect: blocked([F('STG-DELIVERABLE-MISSING', { stage: 'qa' })]) },
  // §10.3
  { name: 'approval-unknown-key', clause: '§10.3, §6', what: 'the final approval is signed by a key k9 that only the head copy of the policy lists',
    build: c => {
      c.files[HEAD_POLICY] = HEAD_YAML.replace('        publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="\n',
        `        publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="\n      - keyId: k9\n        algorithm: ed25519\n        publicKey: "${publicB64('rogue')}"\n`);
      if (c.files[HEAD_POLICY] === HEAD_YAML) throw new Error('head policy anchor');
    },
    post: c => { c.files[approvalFile('g-final')] = approval(c, 'g-final', 'approver-one', { keyId: 'k9', key: 'rogue' }); },
    expect: blocked([GAM('g-final')], { notices: [F('AUTH-UNKNOWN-KEY', { gateId: 'g-final' })] }) },
  { name: 'approval-small-order-key', clause: '§6 (small-order key refusal, proposal)', world: 'signed',
    what: 'the trusted policy lists the identity encoding as approver-three\'s key and the only final approval is forged under it (R = identity, S = 0)',
    build: c => { c.policy.approvers.find(a => a.id === 'approver-three').keys[0].publicKey = SMALL_ORDER_IDENTITY; },
    sign: [['g-analysis', 'approver-one'], ['g-design', 'approver-one'], ['g-review', 'approver-one'], ['g-final', 'approver-three']],
    post: c => {
      const p = `${CH}approvals/g-final-approver-three.json`;
      const a = { schemaVersion: 'g1-approval-1', changeId: c.change.changeId, gateId: 'g-final', decision: 'approve',
        subjectDigest: subjectDigest(c, 'g-final'), policyDigest: c.policyDigest, approverId: 'approver-three', keyId: 'k1',
        issuedAt: T('09', '12:00:00'), expiresAt: T(10, '12:00:00'), reason: 'Forged without a private key.' };
      a.signature = Buffer.concat([Buffer.from(SMALL_ORDER_IDENTITY, 'base64'), Buffer.alloc(32)]).toString('base64');
      c.files[p] = ser(a);
    },
    expect: blocked([GAM('g-final')], { notices: [F('AUTH-MALFORMED-KEY', { gateId: 'g-final' })] }) },
  // §10.5
  { name: 'deliverable-edited-after-approval', clause: '§10.5, §3, §5 step 7', what: 'design.md is edited after the approvals; the record keeps the old digest',
    build: c => { c.files[CH + 'design.md'] = walkFile(CH + 'design.md') + '\nEdited after approval.\n'; },
    expect: blocked([F('STG-DIGEST-MISMATCH', { stage: 'design' }), GAM('g-design'), GAM('g-review'), GAM('g-final')],
      { notices: ['g-design', 'g-review', 'g-final'].map(g => F('AUTH-STALE-SUBJECT', { gateId: g })) }) },
  { name: 'deliverable-edited-record-updated', clause: '§10.5, §3', what: 'design.md is edited after the approvals and the record and submit event carry the new digest',
    build: c => {
      c.files[CH + 'design.md'] = walkFile(CH + 'design.md') + '\nEdited after approval.\n';
      c.change.stages.find(s => s.stage === 'design').deliverable.sha256 = sha(c.files[CH + 'design.md']);
      delete c.change.events.find(e => e.type === 'submit' && e.stage === 'design').deliverableSha256;
    },
    expect: blocked([GAM('g-design'), GAM('g-review'), GAM('g-final')], { codes: ['GATE-APPROVALS-MISSING', 'STG-DEPENDENCY-BLOCKED'],
      notices: ['g-design', 'g-review', 'g-final'].map(g => F('AUTH-STALE-SUBJECT', { gateId: g })) }) },
  // §10.6
  { name: 'attested-approval-other-change', clause: '§10.6, §6', what: 'the only final approval is an attestation for change chg-0099',
    build: c => { c.files[approvalFile('g-final')] = null; c.attest = [attest('github:approver-two', 'g-final', { changeId: 'chg-0099' })]; },
    expect: blocked([GAM('g-final')], { notices: [F('AUTH-WRONG-CHANGE', { gateId: 'g-final' })] }) },
  { name: 'signed-approval-moved-gate', clause: '§10.6, §2.3', what: 'the signed design approval is copied to the analysis gate by editing gateId',
    build: c => { const a = JSON.parse(base.approvals[approvalFile('g-design')]); a.gateId = 'g-analysis'; c.files[approvalFile('g-analysis')] = ser(a); },
    expect: blocked([GAM('g-analysis')], { notices: [F('AUTH-BAD-SIGNATURE', { gateId: 'g-analysis' })] }) },
  { name: 'attested-final-approval', clause: '§6 (attested source)', what: 'positive control: the final approval comes only from a CI attestation',
    build: c => { c.files[approvalFile('g-final')] = null; c.attest = [attest('github:approver-two', 'g-final')]; }, expect: pass() },
  { name: 'attested-platform-id-case', clause: '§2.4, §6', what: 'positive control: the attestation platform id differs from the policy only in case',
    build: c => { c.files[approvalFile('g-final')] = null; c.attest = [attest('GitHub:Approver-Two', 'g-final')]; }, expect: pass() },
  // §10.7
  { name: 'approver-is-producer', clause: '§10.7, §6', what: 'the security stage was produced by approver-one, who approves the final gate',
    build: c => {
      const me = { id: 'approver-one', kind: 'human' };
      setProducer(c, 'security', me);
      c.change.events.forEach(e => { if (e.stage === 'security') e.actor = me; });
    },
    expect: blocked([GAM('g-final')], { notices: [F('SOD-APPROVER-IS-PRODUCER', { gateId: 'g-final' })] }) },
  { name: 'reviewer-is-author', clause: '§10.7, §2.7, §5 step 7', what: 'the develop author also produces the review stage that reviews develop',
    build: c => { setProducer(c, 'review', CX); c.change.events.forEach(e => { if (e.stage === 'review') e.actor = CX; }); },
    expect: blocked([F('SOD-REVIEWER-IS-AUTHOR', { stage: 'review' })]) },
  // §10.8, §10.9, §10.25
  { name: 'declared-low-on-high-path', clause: '§10.8, §4 steps 1-4', what: 'declaredRisk low on a change that touches src/auth/',
    build: c => { c.change.declaredRisk = 'low'; setPaths(c.subject, [{ path: 'src/auth/session.go', status: 'A' }]); },
    expect: blocked([GAM('g-develop'), GAM('g-final')], { tier: 'high', gates: [{ gateId: 'g-develop', mode: 'human' }] }) },
  { name: 'override-against-rule', clause: '§10.9, §4 step 5', what: 'a low override on a change with a path that a high rule matches',
    build: c => { c.change.riskOverride = { tier: 'low', reason: 'Only the order export changes.' }; setPaths(c.subject, [{ path: 'src/auth/session.go', status: 'A' }]); },
    expect: blocked([F('RISK-OVERRIDE-REFUSED')], { tier: 'high' }) },
  { name: 'override-without-approval', clause: '§10.9, §4 step 5', what: 'a low override with no risk-override approval',
    build: c => { c.change.riskOverride = { tier: 'low', reason: 'Only the order export changes.' }; },
    expect: blocked([F('RISK-OVERRIDE-UNAUTHORIZED')], { tier: 'medium' }) },
  { name: 'code-file-in-change-directory', clause: '§10.25, §4 step 0', what: 'a code file under the change directory matches the high auth rule',
    build: c => setPaths(c.subject, [{ path: '.ai/changes/chg-0042/auth/impl.js', status: 'A' }]),
    expect: blocked([GAM('g-develop')], { tier: 'high', gates: [{ gateId: 'g-develop', mode: 'human' }] }) },
  { name: 'foreign-change-record', clause: '§10.26, §4 step 0', what: 'the pull request also adds a file under another change directory',
    build: c => setPaths(c.subject, [{ path: '.ai/changes/chg-0001/approvals/g-final-approver-one.json', status: 'A' }]),
    expect: blocked([F('CHG-FOREIGN-RECORD')]) },
  // §10.10
  ...['skipped', 'not_run', 'unknown'].map(outcome => ({ name: 'required-check-' + outcome.replace('_', '-'), clause: '§10.10, §2.4, §5 step 7',
    what: `the required unit-tests check is ${outcome} while every approval is present`,
    build: c => { c.checks.results.find(r => r.checkId === 'unit-tests').outcome = outcome; },
    expect: blocked([F('CHK-NOT-PASSED', { stage: 'develop' })]) })),
  // §10.13
  { name: 'policy-pin-digest-stale', clause: '§10.13, §5 step 3', what: 'the change record pins the digest of an older policy',
    build: c => { c.change.policy.sha256 = sha('an older policy'); }, expect: blocked([F('CHG-POLICY-STALE')]) },
  { name: 'policy-pin-revision-stale', clause: '§10.13, §5 step 3', what: 'the change record pins another policy revision',
    build: c => { c.change.policy.revision = 2; }, expect: blocked([F('CHG-POLICY-STALE')]) },
  // §10.14 and §5 step 6
  { name: 'blocking-question-open', clause: '§10.14, §5 step 6', what: 'decision d1 is an open blocking question',
    build: c => { const d = c.change.decisions[0]; d.status = 'open'; delete d.resolution; delete d.resolvedBy; },
    expect: blocked([F('DEC-BLOCKING-OPEN')]) },
  { name: 'assumption-rejected', clause: '§5 step 6', what: 'assumption d2 is rejected',
    build: c => { c.change.decisions[1].status = 'rejected'; }, expect: blocked([F('DEC-ASSUMPTION-REJECTED')]) },
  { name: 'assumption-open-at-merge', clause: '§5 step 6', what: 'assumption d2 is still open in merge phase',
    build: c => { const d = c.change.decisions[1]; d.status = 'open'; delete d.resolution; delete d.resolvedBy; },
    expect: blocked([F('DEC-ASSUMPTION-OPEN')]) },
  // §10.16
  { name: 'source-not-allowed', clause: '§10.16, §5 step 7', what: 'the develop stage cites jira-work-items, outside the developer persona sources',
    build: c => { c.change.stages.find(s => s.stage === 'develop').sources.push({ sha256: sha('jira'), sourceId: 'jira-work-items', version: 'SHOP-118 revision 3' }); },
    expect: blocked([F('SRC-NOT-ALLOWED', { stage: 'develop' })]) },
  { name: 'mandatory-source-missing', clause: '§10.16, §5 step 7', what: 'the design stage does not cite the source mandatory for the architect persona',
    build: c => { const s = c.change.stages.find(x => x.stage === 'design'); s.sources = s.sources.filter(x => x.sourceId !== 'confluence-engineering-standards'); },
    expect: blocked([F('SRC-MANDATORY-MISSING', { stage: 'design' })]) },
  // §10.17
  { name: 'approval-expired', clause: '§10.17, §6 (now < expiresAt)', what: 'now equals the approvals expiresAt',
    build: c => { c.request.now = T(10, '12:00:00'); },
    expect: blocked([GAM('g-final')], { notices: [F('AUTH-EXPIRED', { gateId: 'g-analysis' }), F('AUTH-EXPIRED', { gateId: 'g-final' })] }) },
  { name: 'approval-not-yet-valid', clause: '§10.17, §6 (issuedAt <= now)', what: 'now is one second before the approvals issuedAt',
    build: c => { c.request.now = T('09', '11:59:59'); },
    expect: blocked([GAM('g-final')], { notices: [F('AUTH-NOT-YET-VALID', { gateId: 'g-final' })] }) },
  { name: 'approval-valid-last-second', clause: '§6 (now < expiresAt)', what: 'positive boundary: now is one second before expiresAt',
    build: c => { c.request.now = T(10, '11:59:59'); }, expect: pass() },
  { name: 'approval-valid-at-issue', clause: '§6 (issuedAt <= now)', what: 'positive boundary: now equals issuedAt',
    build: c => { c.request.now = T('09', '12:00:00'); }, expect: pass() },
  // §10.18
  { name: 'floor-final-gate-optional', clause: '§10.18, §2.1 floor 2', what: 'the final gate needs zero approvals at low risk',
    build: c => { c.policy.finalGate.minApprovals.low = 0; }, expect: blocked([F('POL-FLOOR-*')], { gates: [] }) },
  { name: 'floor-approvals-decrease', clause: '§10.18, §2.1 floor 7', what: 'the design gate needs fewer approvals at high than at medium',
    build: c => { c.policy.stages.find(s => s.id === 'design').gate.minApprovals = { low: 1, medium: 2, high: 1 }; },
    expect: blocked([F('POL-FLOOR-*')]) },
  { name: 'floor-human-to-auto', clause: '§10.18, §2.1 floor 7', what: 'the design gate is human at medium and auto at high',
    build: c => { c.policy.stages.find(s => s.id === 'design').gate.mode.high = 'auto'; }, expect: blocked([F('POL-FLOOR-*')]) },
  { name: 'floor-duplicate-key', clause: '§10.29, §2.1 floor 8', what: 'approver-two carries the public key of approver-one',
    build: c => { c.policy.approvers[1].keys[0].publicKey = c.policy.approvers[0].keys[0].publicKey; },
    expect: blocked([F('POL-FLOOR-DUPLICATE-KEY')]) },
  { name: 'floor-no-platform-id', clause: '§10.29, §2.1 floor 8', what: 'approver-two has an empty platformIds list',
    build: c => { c.policy.approvers[1].platformIds = []; }, expect: blocked([F('POL-FLOOR-NO-PLATFORM-ID')]) },
  // §10.19-21
  { name: 'subject-dirty', clause: '§10.19, §5 step 4', what: 'the subject reports a dirty checkout',
    build: c => { c.subject.dirty = true; }, expect: blocked([F('SUBJ-DIRTY')]) },
  { name: 'adapter-digest-stale', clause: '§10.20, §5 step 9', what: 'the Copilot adapter names a digest other than the trusted policy digest',
    build: c => { c.files[COPILOT] = withDigest(base.adapter, sha('stale')); }, expect: blocked([F('ADP-STALE')]) },
  { name: 'schema-invalid-stops-evaluation', clause: '§10.21, §5 step 1', what: 'the change record has an unknown field and the subject is dirty',
    build: c => { c.change.note = 'unknown field'; c.subject.dirty = true; }, expect: blocked([F('SCHEMA-INVALID')], { codes: ['SCHEMA-INVALID'] }) },
  // §10.23, §10.24
  { name: 'approvals-script-entry', clause: '§10.23, §2.3', what: 'approvals/ holds payload.sh',
    build: c => { c.files[CH + 'approvals/payload.sh'] = '#!/bin/sh\necho approved\n'; },
    expect: blocked([F('APR-ENTRY-INVALID', { ref: 'approvals/payload.sh' })], { codes: ['APR-ENTRY-INVALID'] }) },
  { name: 'approvals-subdirectory', clause: '§10.24, §2.3', what: 'approvals/ holds a subdirectory with an approval in it',
    build: c => { c.files[CH + 'approvals/nested/g-final-approver-one.json'] = base.approvals[approvalFile('g-final')]; },
    expect: blocked([F('APR-ENTRY-INVALID', { ref: 'approvals/nested' })], { codes: ['APR-ENTRY-INVALID'] }) },
  { name: 'approvals-oversized', clause: '§10.24, §2.3 (at most 4,096 bytes)', what: 'the final approval is padded with JSON whitespace to 4,097 bytes',
    build: c => { const t = base.approvals[approvalFile('g-final')]; c.files[approvalFile('g-final')] = t + ' '.repeat(4097 - Buffer.byteLength(t)); },
    expect: blocked([F('APR-ENTRY-INVALID', { ref: 'approvals/g-final-approver-one.json' })], { codes: ['APR-ENTRY-INVALID'] }) },
  { name: 'approvals-size-limit-exact', clause: '§2.3 (at most 4,096 bytes)', what: 'positive boundary: the final approval is padded to exactly 4,096 bytes',
    build: c => { const t = base.approvals[approvalFile('g-final')]; c.files[approvalFile('g-final')] = t + ' '.repeat(4096 - Buffer.byteLength(t)); },
    expect: pass() },
  { name: 'approvals-malformed-json', clause: '§10.24, §2.3', what: 'approvals/broken.json is not JSON',
    build: c => { c.files[CH + 'approvals/broken.json'] = '{"schemaVersion":'; },
    expect: blocked([F('APR-ENTRY-INVALID', { ref: 'approvals/broken.json' })], { codes: ['APR-ENTRY-INVALID'] }) },
  { name: 'approvals-schema-invalid', clause: '§10.24, §2', what: 'the final approval carries an unknown field',
    build: c => editApproval(c, 'g-final', a => { a.comment = 'extra'; }),
    expect: blocked([F('APR-ENTRY-INVALID', { ref: 'approvals/g-final-approver-one.json' })], { codes: ['APR-ENTRY-INVALID'] }) },
  { name: 'approvals-duplicate-key', clause: '§10.24, §2 (duplicate keys rejected)', what: 'the final approval repeats the decision key',
    build: c => { c.files[approvalFile('g-final')] = base.approvals[approvalFile('g-final')].replace('{', '{"decision":"approve",'); },
    expect: blocked([F('APR-ENTRY-INVALID', { ref: 'approvals/g-final-approver-one.json' })], { codes: ['APR-ENTRY-INVALID'] }) },
  { name: 'approvals-name-percent-encoded', clause: '§2.3 (name pattern, percent-encoded ref)', what: 'an approval file named bad+name.json',
    build: c => { c.files[CH + 'approvals/bad+name.json'] = base.approvals[approvalFile('g-final')]; },
    expect: blocked([F('APR-ENTRY-INVALID', { ref: 'approvals/bad%2Bname.json' })], { codes: ['APR-ENTRY-INVALID'] }) },
  // §10.27, §10.28
  ...['accepted', 'rejected'].map(status => ({ name: 'blocking-question-' + status, clause: '§10.27, §2.2', what: `blocking question d1 has status ${status}`,
    build: c => { c.change.decisions[0].status = status; }, expect: blocked([F('SCHEMA-INVALID')], { codes: ['SCHEMA-INVALID'] }) })),
  { name: 'attested-reject', clause: '§10.28, §6', what: 'an attested reject on the final gate while its signed approval is valid',
    build: c => { c.attest = [attest('github:approver-two', 'g-final', { decision: 'reject', reason: 'Export leaks customer emails.' })]; },
    expect: blocked([F('GATE-REJECTED', { gateId: 'g-final' })]) },
  // §10.30
  { name: 'attestation-older-than-max-age', clause: '§10.30, §6 (now <= issuedAt + 30 days)', what: 'the only final approval is an attestation 30 days and 1 second old',
    build: c => { c.files[approvalFile('g-final')] = null; c.attest = [attest('github:approver-two', 'g-final', { issuedAt: '2026-11-09T12:29:59Z' })]; },
    expect: blocked([GAM('g-final')], { notices: [F('AUTH-EXPIRED', { gateId: 'g-final' })] }) },
  { name: 'attestation-at-max-age', clause: '§6 (now <= issuedAt + 30 days)', what: 'positive boundary: the attestation is exactly 30 days old',
    build: c => { c.files[approvalFile('g-final')] = null; c.attest = [attest('github:approver-two', 'g-final', { issuedAt: '2026-11-09T12:30:00Z' })]; },
    expect: pass() },
  { name: 'policy-inside-repo', clause: '§10.30, §2.5', what: 'merge phase reads the policy from the head checkout',
    build: c => { c.request.policy = HEAD_POLICY; }, expect: blocked([F('IN-POLICY-UNTRUSTED')], { codes: ['IN-POLICY-UNTRUSTED'] }) },
  // §10.31, §10.32
  { name: 'change-record-not-new', clause: '§10.31, §5 step 4', what: 'the subject lists the change file as modified, not added',
    build: c => { c.subject.changedPaths.find(p => p.path.endsWith('/change.json')).status = 'M'; }, expect: blocked([F('CHG-RECORD-NOT-NEW')]) },
  ...[['missing', a => { delete a.reason; }], ['empty', a => { a.reason = ''; }], ['too-long', a => { a.reason = 'x'.repeat(501); }],
    ['control-character', a => { a.reason = 'Reviewed\u0085the vector.'; }]].map(([kind, edit]) => ({
    name: 'approval-reason-' + kind, clause: '§10.32, §2.3', what: `the committed final approval has a ${kind.replace('-', ' ')} reason`,
    build: c => editApproval(c, 'g-final', edit),
    expect: blocked([F('APR-ENTRY-INVALID', { ref: 'approvals/g-final-approver-one.json' })], { codes: ['APR-ENTRY-INVALID'] }) })),
  { name: 'approval-reason-edited', clause: '§10.32, §2.3', what: 'the final approval reason is edited after signing',
    build: c => editApproval(c, 'g-final', a => { a.reason = 'Reviewed the public vector!'; }),
    expect: blocked([GAM('g-final')], { notices: [F('AUTH-BAD-SIGNATURE', { gateId: 'g-final' })] }) },
  { name: 'approval-reason-500-code-points', clause: '§2.3 (1 to 500 code points)', what: 'the reason is edited to 500 non-BMP code points (2,000 bytes, 1,000 UTF-16 units): schema-valid, so only the signature fails',
    build: c => editApproval(c, 'g-final', a => { a.reason = '\u{1D11E}'.repeat(500); }),
    expect: blocked([GAM('g-final')], { codes: ['GATE-APPROVALS-MISSING'], notices: [F('AUTH-BAD-SIGNATURE', { gateId: 'g-final' })] }) },
  ...[['missing', undefined], ['empty', ''], ['too-long', 'x'.repeat(501)], ['control-character', 'Reviewed\u0007in the pull request.']].map(([kind, reason]) => ({
    name: 'attestation-reason-' + kind, clause: '§10.32, §2.4', what: `an attestation entry with a ${kind.replace('-', ' ')} reason`,
    build: c => { c.attest = [attest('github:approver-two', 'g-final')]; c.attest[0].reason = reason; },
    expect: blocked([F('SCHEMA-INVALID', { ref: 'attestations' })], { codes: ['SCHEMA-INVALID'] }) })),
  // §10.33-38, §10.49 layers
  ...[['layer-min-approvals-lowered', '§10.33', 'the parent requires two final approvals at medium', p => { p.finalGate.minApprovals.medium = 2; }, 'layer:0/finalGate.minApprovals.medium'],
    ['layer-stage-removed', '§10.34', 'the parent has a compliance stage the repository policy lacks', p => {
      p.stages.push({ dependsOn: ['security'], gate: { approverRoles: [], id: 'g-compliance', minApprovals: { high: 0, low: 0, medium: 0 }, mode: { high: 'auto', low: 'auto', medium: 'auto' } },
        id: 'compliance', persona: 'security', requiredChecks: { high: [], low: [], medium: [] }, reviews: [], subject: 'deliverable' });
    }, 'layer:0/stage:compliance'],
    ['layer-human-mode-relaxed', '§10.35', 'the parent develop gate is human at medium', p => { p.stages.find(s => s.id === 'develop').gate.mode.medium = 'human'; }, 'layer:0/stage:develop.gate.mode.medium'],
    ['layer-rule-tier-lowered', '§10.37', 'the parent docs rule is medium', p => { p.risk.rules.find(r => r.id === 'docs').tier = 'medium'; }, 'layer:0/rule:docs.tier'],
    ['layer-lifecycle-relaxed', '§10.49', 'the parent allows at most two returns', p => { p.lifecycle = { maxReturns: 2 }; }, 'layer:0/lifecycle.maxReturns'],
  ].map(([name, clause, what, edit, ref]) => ({ name, clause: clause + ', §2.6', what,
    build: c => { const p = clone(neutralParent); edit(p); c.parents = [ser(p)]; },
    expect: blocked([F('POL-LAYER-WEAKENED', { ref })], { codes: ['POL-LAYER-WEAKENED'] }) })),
  { name: 'parent-policy-inside-repo', clause: '§10.38, §2.5', what: 'a parent layer is read from the head checkout',
    build: c => { c.request.parentPolicies = [HEAD_POLICY]; },
    expect: blocked([F('IN-POLICY-UNTRUSTED', { path: '/parentPolicies/0' })], { codes: ['IN-POLICY-UNTRUSTED'] }) },
  { name: 'layer-neutral-parent', clause: '§2.6, §3 (layer:<n>)', world: 'signed', what: 'positive control: a parent the repository policy does not weaken; the final gate binds its digest',
    build: c => { c.parents = [ser(neutralParent)]; }, expect: pass({ subjects: ['g-final'] }) },
  { name: 'lifecycle-setting-out-of-range', clause: '§10.49, §2.1, §5 step 1', what: 'lifecycle.maxReturns is 21; the published schema bounds it to 1..20, so loading stops',
    build: c => { c.policy.lifecycle = { maxReturns: 21 }; }, expect: blocked([F('SCHEMA-INVALID', { ref: 'policy' })], { codes: ['SCHEMA-INVALID'] }) },
  // §10.39 chain
  { name: 'event-removed', clause: '§10.39, §2.7, §8 (gate status)', what: 'event 3 is removed from the log',
    post: c => { c.change.events.splice(2, 1); }, expect: blocked([F('LIF-EVENT-INVALID', { ref: '3', detail: 'seq' })], { status: INVALID_LOG }) },
  { name: 'events-reordered', clause: '§10.39, §2.7, §8 (gate status)', what: 'events 3 and 4 swap places and are renumbered',
    post: c => { const ev = c.change.events; [ev[2], ev[3]] = [ev[3], ev[2]]; ev[2].seq = 3; ev[3].seq = 4; },
    expect: blocked([F('LIF-EVENT-INVALID', { ref: '3', detail: 'prev' })], { status: INVALID_LOG }) },
  { name: 'event-seq-mismatch', clause: '§10.39, §2.7, §8 (gate status)', what: 'event 5 carries seq 7 inside an otherwise consistent chain',
    build: c => { c.change.events[4]._seq = 7; }, expect: blocked([F('LIF-EVENT-INVALID', { ref: '5', detail: 'seq' })], { status: INVALID_LOG }) },
  // §10.40 illegal events
  ...[['claim-before-dependency', 'a claim of design before analysis is submitted', [E('claim', 'analysis', A, T('09', '08:40:00')), E('claim', 'design', A, T('09', '09:05:00'))], '2', 'dependency:analysis'],
    ['second-holder-claim', 'another actor claims analysis while it is held', [E('claim', 'analysis', A, T('09', '08:40:00')), E('claim', 'analysis', B, T('09', '09:00:00'))], '2', 'claim-not-stale'],
    ['holder-claims-again', 'the holder claims analysis a second time', [E('claim', 'analysis', A, T('09', '08:40:00')), E('claim', 'analysis', A, T('09', '09:00:00'))], '2', 'state:claimed'],
    ['submit-by-non-holder', 'an actor who does not hold analysis submits it', [E('claim', 'analysis', A, T('09', '08:40:00')), E('submit', 'analysis', B, T('09', '09:00:00'))], '2', 'not-holder'],
    ['handoff-by-non-holder', 'an actor who does not hold analysis hands it over', [E('claim', 'analysis', A, T('09', '08:40:00')),
      E('handoff', 'analysis', B, T('09', '08:50:00'), { to: C, reason: 'Taking over.' })], '2', 'not-holder'],
    ['release-by-non-holder', 'an actor who does not hold analysis releases it', [E('claim', 'analysis', A, T('09', '08:40:00')),
      E('release', 'analysis', B, T('09', '08:50:00'), { reason: 'Not mine.' })], '2', 'not-holder'],
    ['submit-after-handoff', 'the former holder submits after handing analysis over', [E('claim', 'analysis', A, T('09', '08:40:00')),
      E('handoff', 'analysis', A, T('09', '08:50:00'), { to: B, reason: 'Session ends.' }), E('submit', 'analysis', A, T('09', '09:00:00'))], '3', 'not-holder'],
    ['takeover-at-ttl', 'a takeover exactly 72 hours after the claim (§10.46)', [E('claim', 'analysis', A, T('06', '08:40:00')), E('claim', 'analysis', B, T('09', '08:40:00'))], '2', 'claim-not-stale'],
  ].map(([name, what, events, ref, detail]) => ({ name, clause: '§10.40, §2.7', what,
    build: c => { c.change.events = events; }, expect: blocked([F('LIF-EVENT-INVALID', { ref, detail })]) })),
  { name: 'event-too-late', clause: '§10.40, §2.7 (no later than now plus 5 minutes)', what: 'the last event is 5 minutes and 1 second after now',
    build: c => { c.change.events[11].at = T('09', '12:35:01'); }, expect: blocked([F('LIF-EVENT-INVALID', { ref: '12', detail: 'time-future' })]) },
  { name: 'event-at-future-bound', clause: '§2.7 (no later than now plus 5 minutes)', what: 'positive boundary: the last event is exactly 5 minutes after now',
    build: c => { c.change.events[11].at = T('09', '12:35:00'); }, expect: pass({ status: { exit: 0, valid: true } }) },
  { name: 'event-earlier-than-previous', clause: '§10.40, §2.7', what: 'the last event is earlier than the one before it',
    build: c => { c.change.events[11].at = T('09', '11:04:00'); }, expect: blocked([F('LIF-EVENT-INVALID', { ref: '12', detail: 'time-order' })]) },
  // §10.41
  { name: 'stage-never-submitted', clause: '§10.41, §2.7', what: 'the security stage has no events',
    build: c => { c.change.events = c.change.events.slice(0, 10); }, expect: blocked([F('LIF-STAGE-NOT-SUBMITTED', { stage: 'security' })]) },
  { name: 'stage-claimed-at-merge', clause: '§10.41, §2.7', what: 'the security stage is claimed, not submitted',
    build: c => { c.change.events = c.change.events.slice(0, 11); }, expect: blocked([F('LIF-STAGE-NOT-SUBMITTED', { stage: 'security' })]) },
  { name: 'stage-released-at-merge', clause: '§10.41, §2.7', what: 'the security stage is claimed and released',
    build: c => { c.change.events = [...c.change.events.slice(0, 11), E('release', 'security', IL, T('09', '11:20:00'), { reason: 'Out of office.' })]; },
    expect: blocked([F('LIF-STAGE-NOT-SUBMITTED', { stage: 'security' })]) },
  { name: 'stage-returned-at-merge', clause: '§10.41, §2.7', what: 'security returns qa and neither is submitted again',
    build: c => { c.change.events = [...c.change.events.slice(0, 11), E('return', 'security', IL, T('09', '11:20:00'), { target: 'qa', reason: 'Missing negative tests.' })]; },
    expect: blocked([F('LIF-STAGE-NOT-SUBMITTED', { stage: 'qa' }), F('LIF-STAGE-NOT-SUBMITTED', { stage: 'security' })],
      { status: { exit: 0, valid: true, stages: [{ stage: 'qa', state: 'returned' }, { stage: 'security', state: 'returned' }] } }) },
  // §10.42
  { name: 'return-rework-identical-bytes', clause: '§10.42, §2.7, §3', what: 'review returns develop; develop and later stages are redone with identical bytes after the published approvals',
    build: c => {
      c.change.events = [...tail(0).slice(0, 6), E('claim', 'review', CP, T('09', '10:06:00')),
        E('return', 'review', CP, T('09', '10:07:00'), { target: 'develop', reason: 'Totals are not rounded.' }),
        E('claim', 'develop', CX, T('09', '10:08:00')), E('submit', 'develop', CX, T('09', '10:09:00')), ...tail(6)];
    },
    expect: blocked([GAM('g-review')], { codes: ['GATE-APPROVALS-MISSING', 'STG-DEPENDENCY-BLOCKED'], notices: [F('AUTH-STALE-SUBJECT', { gateId: 'g-review' })],
      gates: [{ gateId: 'g-analysis', status: 'passed' }, { gateId: 'g-design', status: 'passed' }, { gateId: 'g-develop', returns: 1 }, { gateId: 'g-final', status: 'passed' }] }) },
  // §10.43, §10.44
  { name: 'submit-entry-mismatch', clause: '§10.43, §2.7, §8 (gate status)', what: 'the qa entry names a producer other than its submitter',
    build: c => setProducer(c, 'qa', C), expect: blocked([F('LIF-SUBMIT-MISMATCH', { stage: 'qa' })], { status: INVALID_LOG }) },
  { name: 'submit-entry-digest-mismatch', clause: '§10.43, §2.7', what: 'the qa entry claims a deliverable digest other than its latest submit',
    build: c => { c.change.stages.find(s => s.stage === 'qa').deliverable.sha256 = sha('another qa report'); },
    expect: blocked([F('LIF-SUBMIT-MISMATCH', { stage: 'qa' })], { status: INVALID_LOG }) },
  { name: 'reviewer-after-reopen-handover', clause: '§10.44, §2.7', what: 'the develop submitter reopens develop, hands it over, then reviews it',
    build: c => {
      c.change.events = [...tail(0).slice(0, 6), E('reopen', 'develop', CX, T('09', '10:06:00'), { reason: 'Rework the totals.' }),
        E('claim', 'develop', CX, T('09', '10:07:00')), E('handoff', 'develop', CX, T('09', '10:08:00'), { to: C, reason: 'Session ends.' }),
        E('submit', 'develop', C, T('09', '10:09:00')), E('claim', 'review', CX, T('09', '10:10:00')), E('submit', 'review', CX, T('09', '10:40:00')), ...tail(8)];
      setProducer(c, 'develop', C); setProducer(c, 'review', CX);
    },
    expect: blocked([F('SOD-REVIEWER-IS-AUTHOR', { stage: 'review' })]) },
  { name: 'agent-fills-human-persona', clause: '§10.15, §10.44, §5 step 7', world: 'signed', what: 'the security persona is human-only and an agent claims and submits it',
    build: c => {
      c.policy.personas.find(p => p.id === 'security').fills = ['human'];
      setProducer(c, 'security', C); c.change.events.forEach(e => { if (e.stage === 'security') e.actor = C; });
    },
    expect: blocked([F('PER-FILL-NOT-ALLOWED', { stage: 'security' })]) },
  ...[['event-agent-claims-human-persona', C, false], ['event-human-claims-human-persona', IL, true]].map(([name, actor, legal]) => ({
    name, clause: '§10.44, §8 (gate event)', world: 'signed',
    what: legal ? 'positive control: gate event accepts a human claim of the human-only security stage' : 'gate event refuses an agent claim of the human-only security stage',
    build: c => {
      c.policy.personas.find(p => p.id === 'security').fills = ['human'];
      c.change.events = c.change.events.slice(0, 10);
      c.files['event-request.json'] = ser({ schemaVersion: 'g1-event-request-1', request: 'request.json', type: 'claim', stage: 'security', actor, at: T('09', '11:05:00') });
    },
    expect: blocked([F('LIF-STAGE-NOT-SUBMITTED', { stage: 'security' })], {
      event: { request: 'event-request.json', exit: legal ? 0 : 4, legal, findings: legal ? [] : [F('PER-FILL-NOT-ALLOWED', { stage: 'security' })] } }),
  })),
  // §10.45
  { name: 'returned-more-than-max', clause: '§10.45, §2.7', what: 'review returns develop four times (maxReturns 3)',
    build: c => { c.change.events = returnsLog(4); }, expect: blocked([GAM('g-develop')], { gates: [{ gateId: 'g-develop', mode: 'human', returns: 4 }] }) },
  { name: 'returned-at-max', clause: '§2.7 (more than maxReturns)', world: 'signed', what: 'positive boundary: review returns develop three times; the develop gate stays auto',
    build: c => { c.change.events = returnsLog(3); }, expect: pass({ gates: [{ gateId: 'g-develop', mode: 'auto', returns: 3 }] }) },
  // §10.46
  { name: 'takeover-after-ttl', clause: '§10.46, §2.7', world: 'signed', what: 'positive control: another actor takes over analysis 72 hours and 1 second after the claim',
    build: c => {
      c.change.events = [E('claim', 'analysis', A, T('06', '08:39:59')), E('claim', 'analysis', B, T('09', '08:40:00')), E('submit', 'analysis', B, T('09', '09:00:00')), ...tail(2)];
      setProducer(c, 'analysis', B);
    }, expect: pass() },
  // §10.47
  { name: 'strict-code-before-deliverable', clause: '§10.47, §2.7 (proof of order)', world: 'signed', what: 'strict sequencing; the first commit adds code before any deliverable',
    build: c => { c.policy.lifecycle = { sequencing: 'strict' }; codeFirst(c); },
    expect: blocked([F('LIF-ORDER-CODE-BEFORE-DESIGN', { stage: 'analysis' }), F('LIF-ORDER-CODE-BEFORE-DESIGN', { stage: 'design' })],
      { codes: ['LIF-ORDER-CODE-BEFORE-DESIGN'], status: ORDER_VIOLATED }) },
  { name: 'recorded-code-before-deliverable', clause: '§10.47, §2.7 (recorded), §8 (gate status)', world: 'signed', what: 'the same history under recorded sequencing is shown in gate status, not blocking',
    build: c => codeFirst(c), expect: pass({ status: ORDER_VIOLATED }) },
  // §10.48
  { name: 'subject-last-commit-mismatch', clause: '§10.48, §2.4', what: 'the last listed commit is not headCommit',
    build: c => { c.subject.commits.at(-1).commit = 'c4063cc3a474b3ceb98cdf3d694c8489f85ebb6e'; },
    expect: blocked([F('IN-SUBJECT-INVALID', { ref: 'commits' })], { codes: ['IN-SUBJECT-INVALID'] }) },
  // §10.50 adapters
  { name: 'policy-pr-adapter-trusted-digest', clause: '§10.50, §5 step 9', what: 'the pull request changes the policy and leaves the adapter at the trusted digest',
    build: c => setPaths(c.subject, [{ path: '.ai/standards/aip-governance.yaml', status: 'M' }]),
    expect: blocked([F('ADP-STALE', { detail: 'head-policy' })], { tier: 'high' }) },
  { name: 'policy-pr-adapter-other-digest', clause: '§10.50, §5 step 9', what: 'the pull request changes the policy and the adapter names neither digest',
    build: c => { setPaths(c.subject, [{ path: '.ai/standards/aip-governance.yaml', status: 'M' }]); c.files[COPILOT] = withDigest(base.adapter, sha('other')); },
    expect: blocked([F('ADP-STALE', { detail: 'head-policy' })]) },
  { name: 'adapter-head-digest-without-policy-pr', clause: '§10.50, §5 step 9', what: 'the adapter names the head policy digest in a pull request that does not change the policy',
    build: c => { c.files[COPILOT] = withDigest(base.adapter, H); }, expect: blocked([F('ADP-STALE')]) },
  { name: 'record-pins-head-policy', clause: '§10.50, §5 step 3', what: 'the change record pins the head policy instead of the trusted one',
    build: c => { c.change.policy.sha256 = H; }, expect: blocked([F('CHG-POLICY-STALE')]) },
  { name: 'policy-pr-adapter-head-digest', clause: '§10.50, §5 steps 8-9', world: 'signed', tier: 'high', what: 'positive control: a policy pull request with adapters at the head digest and a policy owner',
    build: c => { setPaths(c.subject, [{ path: '.ai/standards/aip-governance.yaml', status: 'M' }]); c.adapterDigest = H; },
    expect: pass({ tier: 'high' }) },
  { name: 'policy-deleted-trusted-digest', clause: '§10.50, §5 step 9', world: 'signed', tier: 'high', what: 'positive control: the pull request deletes the policy; adapters at the trusted digest',
    build: c => { setPaths(c.subject, [{ path: '.ai/standards/aip-governance.yaml', status: 'D' }]); c.files[HEAD_POLICY] = null; },
    expect: pass({ tier: 'high' }) },
  { name: 'policy-path-absent-trusted-digest', clause: '§10.50, §5 step 9', world: 'signed', tier: 'high', what: 'positive control: the policy path is listed as modified but the head has no file there',
    build: c => { setPaths(c.subject, [{ path: '.ai/standards/aip-governance.yaml', status: 'M' }]); c.files[HEAD_POLICY] = null; },
    expect: pass({ tier: 'high' }) },
  // §10.12
  { name: 'policy-owner-missing', clause: '§10.12, §4 step 3, §5 step 8', world: 'signed', tier: 'high', what: 'a workflow file changes and no final approver is a policy owner',
    build: c => setPaths(c.subject, [{ path: '.github/workflows/ci.yml', status: 'A' }]),
    sign: DEFAULT_SIGN.high.filter(([g]) => g !== 'g-final').concat([['g-final', 'approver-two'], ['g-final', 'approver-three']]),
    expect: blocked([F('GATE-POLICY-OWNER-MISSING')], { codes: ['GATE-POLICY-OWNER-MISSING'], tier: 'high' }) },
  { name: 'policy-file-edit-owner-missing', clause: '§10.12, §4 step 3, §5 steps 8-9', world: 'signed', tier: 'high', what: 'the pull request edits the policy file (adapters at the head digest) and no final approver is a policy owner',
    build: c => { setPaths(c.subject, [{ path: '.ai/standards/aip-governance.yaml', status: 'M' }]); c.adapterDigest = H; },
    sign: DEFAULT_SIGN.high.filter(([g]) => g !== 'g-final').concat([['g-final', 'approver-two'], ['g-final', 'approver-three']]),
    expect: blocked([F('GATE-POLICY-OWNER-MISSING')], { codes: ['GATE-POLICY-OWNER-MISSING'], tier: 'high' }) },
  { name: 'policy-owner-present', clause: '§10.12, §5 step 8', world: 'signed', tier: 'high', what: 'positive control: the same change with a policy owner among the final approvers',
    build: c => setPaths(c.subject, [{ path: '.github/workflows/ci.yml', status: 'A' }]), expect: pass({ tier: 'high', subjects: ['g-final'] }) },
  // §10.9, §10.22 risk override
  { name: 'override-authorized', clause: '§4 step 5', world: 'signed', tier: 'low', what: 'positive control: a low override approved by a risk-authority approver',
    build: c => { c.change.riskOverride = { tier: 'low', reason: 'Only the order export changes.' }; },
    sign: [['risk-override', 'approver-one'], ['g-analysis', 'approver-two'], ['g-review', 'approver-two'], ['g-final', 'approver-two']], expect: pass({ tier: 'low', subjects: ['risk-override', 'g-final'] }) },
  { name: 'override-role-missing', clause: '§10.9, §4 step 5, §6', world: 'signed', tier: 'low', what: 'the override is approved by an approver without an overrideRoles role',
    build: c => { c.change.riskOverride = { tier: 'low', reason: 'Only the order export changes.' }; },
    sign: [['risk-override', 'approver-two'], ['g-analysis', 'approver-two'], ['g-review', 'approver-two'], ['g-final', 'approver-two']],
    expect: blocked([F('RISK-OVERRIDE-UNAUTHORIZED')], { notices: [F('AUTH-ROLE-MISSING', { gateId: 'risk-override' })] }) },
  { name: 'override-approver-is-author', clause: '§10.22, §6', world: 'signed', tier: 'low', what: 'the override approver is in subject.actors',
    build: c => { c.change.riskOverride = { tier: 'low', reason: 'Only the order export changes.' }; c.subject.actors.push('github:approver-one'); },
    sign: [['risk-override', 'approver-one'], ['g-analysis', 'approver-two'], ['g-review', 'approver-two'], ['g-final', 'approver-two']],
    expect: blocked([F('RISK-OVERRIDE-UNAUTHORIZED')], { notices: [F('SOD-APPROVER-IS-AUTHOR', { gateId: 'risk-override' })] }) },
  // §10.30 window
  { name: 'approval-window-too-long', clause: '§10.30, §6', world: 'signed', what: 'a signed final approval valid for 30 days and 1 second',
    sign: [...DEFAULT_SIGN.medium.filter(([g]) => g !== 'g-final'), ['g-final', 'approver-one', { expiresAt: '2027-01-08T12:00:01Z' }]],
    expect: blocked([GAM('g-final')], { notices: [F('AUTH-WINDOW-TOO-LONG', { gateId: 'g-final' })] }) },
  { name: 'approval-window-at-max', clause: '§6 (at most approvalMaxAgeDays)', world: 'signed', what: 'positive boundary: a signed final approval valid for exactly 30 days',
    sign: [...DEFAULT_SIGN.medium.filter(([g]) => g !== 'g-final'), ['g-final', 'approver-one', { expiresAt: '2027-01-08T12:00:00Z' }]],
    expect: pass({ subjects: ['g-analysis', 'g-design', 'g-review', 'g-final'] }) },
];

// Review returns develop n times; everything after is the published history with later times.
function returnsLog(n) {
  const ev = tail(0).slice(0, 6);
  let t = T('09', '10:06:00');
  const next = () => (t = plus(t, 60));
  for (let i = 0; i < n; i++) {
    ev.push(E('claim', 'review', CP, next()), E('return', 'review', CP, next(), { target: 'develop', reason: `Return ${i + 1}: totals are not rounded.` }),
      E('claim', 'develop', CX, next()), E('submit', 'develop', CX, next()));
  }
  ev.push(E('claim', 'review', CP, next()), E('submit', 'review', CP, next()));
  for (const e of tail(8)) ev.push({ ...e, at: next() });
  return ev;
}
// The first commit adds only code; the second (headCommit) adds the change record and approvals.
function codeFirst(c) {
  const all = c.subject.changedPaths;
  const code = all.filter(p => p.path.startsWith('src/'));
  const record = all.filter(p => !p.path.startsWith('src/'));
  c.subject.commits = [{ commit: 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678', changedPaths: code },
    { commit: c.subject.headCommit, changedPaths: record, approvals: true }];
}

// ---- build every case ----
function build(def) {
  const signed = def.world === 'signed';
  const ctx = {
    policy: signed ? signedPolicy() : clone(base.policy), change: clone(base.change), subject: clone(base.subject),
    request: clone(base.request), checks: clone(base.checks), files: {}, parents: [], attest: null, tier: def.tier ?? 'medium',
  };
  ctx.change.events = baseEvents();
  def.build?.(ctx);
  rechain(ctx);
  const policyText = ser(ctx.policy) + '\n';
  ctx.policyDigest = sha(policyText);
  if (signed) ctx.change.policy.sha256 = ctx.policyDigest;
  const out = {};
  if (policyText !== ser(base.policy) + '\n') out['trusted/policy.json'] = policyText;
  if (ctx.parents.length) {
    ctx.request.parentPolicies ??= ctx.parents.map((_, n) => `trusted/parent-${n}.json`);
    ctx.parents.forEach((text, n) => { out[`trusted/parent-${n}.json`] = text; });
  }
  if (signed) {
    for (const p of Object.keys(base.approvals)) out[p] = null;
    out[COPILOT] = withDigest(base.adapter, ctx.adapterDigest ?? ctx.policyDigest);
    const approvalPaths = [];
    for (const [g, who, o] of def.sign ?? DEFAULT_SIGN[ctx.tier]) {
      // The risk-override gate files are named override-<approver>.json: any name matching §2.3 is valid, and
      // a long name after "risk-" would trip common secret scanners (sk-...).
      const p = `${CH}approvals/${g === 'risk-override' ? 'override' : g}-${who}.json`;
      out[p] = approval(ctx, g, who, o);
      approvalPaths.push({ path: p.slice('head/'.length), status: 'A' });
    }
    // Approval files are part of the head commit's path list (§2.4); they are change-record paths (§4 step 0).
    const last = ctx.subject.commits.at(-1);
    for (const list of [last, ctx.subject]) {
      list.changedPaths = [...list.changedPaths.filter(p => !p.path.includes('/approvals/')), ...approvalPaths].sort((a, b) => byBytes(a.path, b.path));
    }
    delete last.approvals;
  }
  if (ctx.attest) {
    ctx.request.attestations = 'attestations.json';
    const entries = ctx.attest.map(e => Object.fromEntries(Object.entries(e).map(([k, v]) =>
      [k, v === '@policy' ? ctx.policyDigest : typeof v === 'string' && v.startsWith('@') ? subjectDigest(ctx, v.slice(1)) : v])));
    out['attestations.json'] = ser({ schemaVersion: 'g1-attestations-1', source: 'github-pull-request-reviews', entries });
  }
  def.post?.(ctx);
  for (const [p, doc, ref] of [['head/.ai/changes/chg-0042/change.json', ctx.change, base.change], ['subject.json', ctx.subject, base.subject],
    ['request.json', ctx.request, base.request]]) {
    if (ser(doc) !== ser(ref)) out[p] = ser(doc);
  }
  if (JSON.stringify(ctx.checks) !== JSON.stringify(base.checks)) out['checks.json'] = ser(ctx.checks);
  Object.assign(out, ctx.files);
  const expect = def.expect;
  const subjects = expect.subjects && Object.fromEntries(expect.subjects.map(g => [g, subjectDigest(ctx, g)]));
  return {
    out,
    entry: canon({
      codes: expect.codes, description: `${def.clause}: ${def.what}.`, event: expect.event, exit: expect.exit, files: null, findings: expect.findings, status: expect.status,
      gates: expect.gates, name: def.name, notices: expect.notices, result: expect.result, subjects, tier: expect.tier,
    }),
  };
}

const suitePath = join(vdir, 'suite.json');
const suite = JSON.parse(readFileSync(suitePath, 'utf8'));
const keep = suite.cases.slice(0, ORIGINAL);
const originalNames = new Set(keep.map(c => c.name));
const seen = new Set();
const generated = [];
for (const def of cases) {
  if (originalNames.has(def.name) || seen.has(def.name) || !/^[a-z0-9-]+$/.test(def.name)) throw new Error('bad case name ' + def.name);
  seen.add(def.name);
  const { out, entry } = build(def);
  const dir = join(vdir, 'fixtures', def.name);
  rmSync(dir, { recursive: true, force: true });
  const files = {};
  for (const p of Object.keys(out).sort()) {
    if (out[p] === null) { files[p] = null; continue; }
    const rel = `fixtures/${def.name}/${p.replace(/^head\//, '').replaceAll('/', '__')}`;
    mkdirSync(dirname(join(vdir, rel)), { recursive: true });
    writeFileSync(join(vdir, rel), out[p]);
    files[p] = rel;
  }
  entry.files = files;
  generated.push(entry);
}
suite.cases = [...keep, ...generated];
writeFileSync(suitePath, JSON.stringify(suite, null, 2) + '\n');
console.log(`kept ${keep.length} published cases, generated ${generated.length}`);
