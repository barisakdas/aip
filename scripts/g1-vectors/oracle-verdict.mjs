// An independent reading of the G1 merge-phase rules (protocol/governance/g1/README.md), written for
// the oracle. It never runs or imports the Go verifier and reads no strict-results.json.
//
// Scope: what the published vectors exercise in merge phase. Schema validation is targeted, not a
// JSON Schema engine: only the constraints the vectors touch are checked. Policy floors cover 2, 7
// and 8; layers cover the rows of §2.6 listed in checkLayers. Text output, `gate status`, the brief,
// design phase and YAML policies are out of scope (a YAML policy is only located, never parsed).
import { createHash, createPublicKey, verify } from 'node:crypto';

const sha = b => createHash('sha256').update(b).digest('hex');
const lines = f => f.join('\n') + '\n';
const byBytes = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b));
const ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const SHA = /^[a-f0-9]{64}$/;
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const PLATFORM = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/;
const RANK = { low: 0, medium: 1, high: 2 };
const TIERS = ['low', 'medium', 'high'];
const DAY = 86400000;

// ---- strict JSON: duplicate keys rejected (§2) ----
export function strictJSON(text) {
  let i = 0;
  const ws = () => { while (/[ \t\r\n]/.test(text[i] ?? '')) i++; };
  const fail = () => { throw new SyntaxError('invalid JSON at ' + i); };
  function value() {
    ws();
    const ch = text[i];
    if (ch === '{') {
      i++; const o = {}; ws();
      if (text[i] === '}') { i++; return o; }
      for (;;) {
        ws(); if (text[i] !== '"') fail();
        const k = string(); ws(); if (text[i++] !== ':') fail();
        if (Object.hasOwn(o, k)) throw new SyntaxError('duplicate key ' + k);
        o[k] = value(); ws();
        if (text[i] === ',') { i++; continue; }
        if (text[i++] === '}') return o;
        fail();
      }
    }
    if (ch === '[') {
      i++; const a = []; ws();
      if (text[i] === ']') { i++; return a; }
      for (;;) { a.push(value()); ws(); if (text[i] === ',') { i++; continue; } if (text[i++] === ']') return a; fail(); }
    }
    if (ch === '"') return string();
    const m = /^(?:-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)/.exec(text.slice(i));
    if (!m) fail();
    i += m[0].length;
    return JSON.parse(m[0]);
  }
  function string() {
    const m = /^"(?:[^"\\\u0000-\u001f]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*"/.exec(text.slice(i));
    if (!m) fail();
    i += m[0].length;
    return JSON.parse(m[0]);
  }
  const v = value(); ws();
  if (i !== text.length) fail();
  return v;
}

const reasonOK = r => typeof r === 'string' && [...r].length >= 1 && [...r].length <= 500 && !/[\u0000-\u001f\u007f-\u009f]/u.test(r);
const exactKeys = (o, required, optional = []) => o && typeof o === 'object' && !Array.isArray(o) &&
  required.every(k => Object.hasOwn(o, k)) && Object.keys(o).every(k => required.includes(k) || optional.includes(k));

// ---- canonical bytes (§2.3, §2.7, §3) ----
export const statement = a => Buffer.from('AIP-G1-APPROVAL\0' + lines([a.schemaVersion, a.changeId, a.gateId, a.decision,
  a.subjectDigest, a.policyDigest, a.approverId, a.keyId, a.issuedAt, a.expiresAt, a.reason]));
export const eventLine = e => lines(['AIP-G1-EVENT', [e.seq, e.type, e.stage, e.actor?.kind ?? '', e.actor?.id ?? '', e.actor?.tool ?? '',
  e.at, e.to?.kind ?? '', e.to?.id ?? '', e.to?.tool ?? '', e.target ?? '', e.reason ?? '', e.deliverableSha256 ?? '', e.prev].join('\t')]);
const decisionsDigest = ds => sha(lines(['AIP-G1-DECISIONS', ...ds.toSorted((a, b) => byBytes(a.id, b.id))
  .map(d => [d.id, d.kind, d.stage, d.status, sha(d.text), sha(d.resolution ?? '')].join('\t'))]));
// Small-order public keys (libsodium's ge25519_has_small_order blocklist, sign bit cleared): Node,
// like Go's crypto/ed25519, accepts forged signatures under them, so they are refused before verify.
const SMALL_ORDER = ['0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'];
function smallOrder(publicKey) {
  const x = Buffer.from(publicKey, 'base64');
  if (x.length !== 32) return false;
  x[31] &= 0x7f;
  return SMALL_ORDER.includes(x.toString('hex'));
}
function signatureValid(a, publicKey) {
  const x = Buffer.from(publicKey, 'base64');
  const key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: x.toString('base64url') } });
  return verify(null, statement(a), key, Buffer.from(a.signature, 'base64'));
}

// ---- path patterns (§2) ----
export function matches(pattern, path) {
  if (pattern.endsWith('/')) return path.startsWith(pattern);
  const p = pattern.split('/'), s = path.split('/');
  const seg = (pp, ss) => new RegExp('^' + pp.split('*').map(x => x.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^/]*') + '$').test(ss);
  const go = (i, j) => {
    if (i === p.length) return j === s.length;
    if (p[i] === '**') { for (let k = j; k <= s.length; k++) if (go(i + 1, k)) return true; return false; }
    return j < s.length && seg(p[i], s[j]) && go(i + 1, j + 1);
  };
  return go(0, 0);
}

// ---- evaluation ----
// files: Map of tree path -> Buffer (absent = no file). Returns {result, codes, findings, notices, tier, gates, subjects}.
export function evaluate(files) {
  const findings = [], notices = [];
  const add = f => { if (!findings.some(x => JSON.stringify(x) === JSON.stringify(f))) findings.push(f); };
  const text = p => files.get(p)?.toString('utf8');
  const out = extra => {
    const codes = [...new Set(findings.map(f => f.code))].sort(byBytes);
    return { result: codes.length ? 'blocked' : 'pass', codes, findings, notices, ...extra };
  };
  const load = (path, ref, version) => {
    const t = text(path);
    if (t === undefined) { add({ code: 'IN-FILE-MISSING', ref }); return undefined; }
    let doc;
    try { doc = strictJSON(t); } catch { add({ code: 'SCHEMA-INVALID', ref }); return undefined; }
    if (doc?.schemaVersion !== version) { add({ code: 'SCHEMA-VERSION-UNSUPPORTED', ref }); return undefined; }
    return doc;
  };

  // §5 step 1: loading and locations.
  const request = load('request.json', 'request', 'g1-request-1');
  if (!request) return out({ gates: [] });
  const repo = request.repoRoot + '/';
  if (request.policy.startsWith(repo)) add({ code: 'IN-POLICY-UNTRUSTED', ref: 'policy', path: '/policy' });
  (request.parentPolicies ?? []).forEach((p, n) => { if (p.startsWith(repo)) add({ code: 'IN-POLICY-UNTRUSTED', path: `/parentPolicies/${n}` }); });
  if (findings.length) return out({ gates: [] });
  const policyBytes = files.get(request.policy);
  const policy = load(request.policy, 'policy', 'g1-policy-1');
  const parents = (request.parentPolicies ?? []).map((p, n) => ({ doc: load(p, `policy-layer:${n}`, 'g1-policy-1'), bytes: files.get(p) }));
  for (const doc of [policy, ...parents.map(x => x.doc)]) {
    if (!doc) continue;
    const lc = doc.lifecycle ?? {};
    const bad = (v, lo, hi) => v !== undefined && !(Number.isInteger(v) && v >= lo && v <= hi);
    if (bad(lc.maxReturns, 1, 20) || bad(lc.claimTtlHours, 1, 720) || bad(doc.approvalMaxAgeDays, 1, 365) ||
      (lc.sequencing !== undefined && !['recorded', 'strict'].includes(lc.sequencing))) add({ code: 'SCHEMA-INVALID', ref: doc === policy ? 'policy' : 'policy-layer' });
  }
  const changeDir = request.change + '/';
  const change = load(changeDir + 'change.json', 'change', 'g1-change-1');
  if (change) {
    const ok = exactKeys(change, ['schemaVersion', 'changeId', 'title', 'requester', 'policy', 'stages', 'decisions', 'events'], ['declaredRisk', 'riskOverride'])
      && change.decisions.every(d => ({ 'blocking-question': ['open', 'answered'], assumption: ['open', 'accepted', 'rejected'], decision: ['accepted'] })[d.kind]?.includes(d.status));
    if (!ok) add({ code: 'SCHEMA-INVALID', ref: 'change' });
  }
  const subject = load(request.subject, 'subject', 'g1-subject-1');
  if (subject && subject.commits.at(-1)?.commit !== subject.headCommit) add({ code: 'IN-SUBJECT-INVALID', ref: 'commits' });
  const checks = load(request.checks, 'checks', 'g1-checks-1');
  let attestations = [];
  if (request.attestations) {
    const doc = load(request.attestations, 'attestations', 'g1-attestations-1');
    const fields = ['platformId', 'changeId', 'gateId', 'decision', 'subjectDigest', 'policyDigest', 'issuedAt', 'reason'];
    if (doc && !doc.entries.every(e => exactKeys(e, fields) && reasonOK(e.reason) && PLATFORM.test(e.platformId))) add({ code: 'SCHEMA-INVALID', ref: 'attestations' });
    attestations = doc?.entries ?? [];
  }
  // §2.3: every entry of approvals/ in merge phase.
  const approvals = [];
  const apDir = changeDir + 'approvals/';
  const entries = new Map();
  for (const [p] of files) if (p.startsWith(apDir)) { const rest = p.slice(apDir.length); const name = rest.split('/')[0]; entries.set(name, entries.get(name) || rest.includes('/')); }
  const fields = ['schemaVersion', 'changeId', 'gateId', 'decision', 'subjectDigest', 'policyDigest', 'approverId', 'keyId', 'issuedAt', 'expiresAt', 'reason', 'signature'];
  for (const [name, isDir] of [...entries].sort((a, b) => byBytes(a[0], b[0]))) {
    const ref = 'approvals/' + [...Buffer.from(name)].map(b => /[A-Za-z0-9._-]/.test(String.fromCharCode(b)) ? String.fromCharCode(b) : '%' + b.toString(16).toUpperCase().padStart(2, '0')).join('');
    const bad = () => add({ code: 'APR-ENTRY-INVALID', ref });
    if (isDir || !/^[a-z0-9][a-z0-9._-]{0,63}\.json$/.test(name)) { bad(); continue; }
    const bytes = files.get(apDir + name);
    if (bytes.length > 4096) { bad(); continue; }
    let a;
    try { a = strictJSON(bytes.toString('utf8')); } catch { bad(); continue; }
    const sig = typeof a?.signature === 'string' && Buffer.from(a.signature, 'base64').length === 64;
    if (!exactKeys(a, fields) || a.schemaVersion !== 'g1-approval-1' || !reasonOK(a.reason) || !sig || !SHA.test(a.subjectDigest) ||
      !SHA.test(a.policyDigest) || !TIME.test(a.issuedAt) || !TIME.test(a.expiresAt) || !['approve', 'reject'].includes(a.decision) ||
      ![a.changeId, a.gateId, a.approverId, a.keyId].every(x => ID.test(x)) || a.changeId !== change?.changeId) { bad(); continue; }
    approvals.push({ ...a, ref });
  }
  if (findings.length || !policy || !change || !subject || !checks) return out({ gates: [] });

  // §5 step 2: floors (2, 7, 8), then layers.
  const P = sha(policyBytes);
  const fg = policy.finalGate;
  if (TIERS.some(t => fg.minApprovals[t] < 1)) add({ code: 'POL-FLOOR-FINAL-GATE' });
  for (const g of [...policy.stages.map(s => s.gate), fg]) {
    if (g.minApprovals.low > g.minApprovals.medium || g.minApprovals.medium > g.minApprovals.high) add({ code: 'POL-FLOOR-MONOTONIC', gateId: g.id });
    if (g.mode && TIERS.some((t, i) => i > 0 && g.mode[TIERS[i - 1]] === 'human' && g.mode[t] === 'auto')) add({ code: 'POL-FLOOR-MONOTONIC', gateId: g.id });
  }
  const keys = policy.approvers.flatMap(a => a.keys.map(k => k.publicKey));
  if (new Set(keys).size !== keys.length) add({ code: 'POL-FLOOR-DUPLICATE-KEY' });
  for (const a of policy.approvers) if (!a.platformIds.length) add({ code: 'POL-FLOOR-NO-PLATFORM-ID', ref: a.id });
  if (findings.length) return out({ gates: [] });
  parents.forEach(({ doc }, n) => checkLayers(doc, policy, n, add));
  if (findings.length) return out({ gates: [] });

  const now = Date.parse(request.now);
  const lc = { maxReturns: policy.lifecycle?.maxReturns ?? 3, claimTtlHours: policy.lifecycle?.claimTtlHours ?? 72, sequencing: policy.lifecycle?.sequencing ?? 'recorded' };
  const maxAge = (policy.approvalMaxAgeDays ?? 30) * DAY;
  const stageById = id => policy.stages.find(s => s.id === id);
  const deps = id => { const seen = new Set(); const walk = x => { for (const d of stageById(x).dependsOn) if (!seen.has(d)) { seen.add(d); walk(d); } }; walk(id); return seen; };
  const entryOf = id => change.stages.find(e => e.stage === id);
  const fileOf = e => e && files.get(changeDir + e.deliverable.path);

  // Step 3.
  if (change.policy.sha256 !== P || change.policy.policyId !== policy.policyId || change.policy.revision !== policy.revision) add({ code: 'CHG-POLICY-STALE' });
  // Step 4.
  if (subject.dirty) add({ code: 'SUBJ-DIRTY' });
  if (checks.headTree !== subject.headTree) add({ code: 'CHK-STALE' });
  const recordRel = changeDir.slice(repo.length);
  const changeFiles = ['change.yaml', 'change.yml', 'change.json'].map(n => recordRel + n);
  const own = subject.changedPaths.filter(p => changeFiles.includes(p.path));
  if (!own.some(p => p.status === 'A') || own.some(p => p.status !== 'A')) add({ code: 'CHG-RECORD-NOT-NEW', path: recordRel.slice(0, -1) });

  // Step 5: risk (§4).
  const protectedPats = [...policy.protectedPaths, request.policyPath, ...policy.adapters.map(a => a.path)];
  const declared = new Set(change.stages.map(e => recordRel + e.deliverable.path));
  let tier = policy.risk.default, policyChange = false, overrideBlocked = false;
  for (const { path } of subject.changedPaths) {
    const isRecord = path.startsWith(recordRel) && (changeFiles.includes(path) || declared.has(path) || /^approvals\/[^/]+\.json$/.test(path.slice(recordRel.length)));
    const isProtected = protectedPats.some(p => matches(p, path));
    if (path.startsWith('.ai/changes/') && !path.startsWith(recordRel)) add({ code: 'CHG-FOREIGN-RECORD', path });
    if (isRecord && !isProtected) continue;
    const rules = policy.risk.rules.filter(r => r.paths.some(p => matches(p, path)));
    const t = rules.length ? rules.reduce((m, r) => RANK[r.tier] > RANK[m] ? r.tier : m, 'low') : policy.risk.default;
    if (RANK[t] > RANK[tier]) tier = t;
    if (rules.some(r => RANK[r.tier] > RANK[change.riskOverride?.tier ?? 'high'])) overrideBlocked = true;
    if (isProtected) { tier = 'high'; policyChange = true; }
  }
  if (change.declaredRisk && RANK[change.declaredRisk] > RANK[tier]) tier = change.declaredRisk;

  const ctx = { policy, change, subject, files, changeDir, P, parents, deps, entryOf, fileOf };
  const validSigned = [];
  const authority = (gateId, roles, boundStages, digest) => {
    let count = 0, rejected = false; const counted = [];
    const candidates = [...approvals.filter(a => a.gateId === gateId).map(a => ({ a, signed: true })),
      ...attestations.filter(a => a.gateId === gateId).map(a => ({ a, signed: false }))];
    for (const { a, signed } of candidates) {
      const fail = code => notices.push({ code, gateId, ...(signed ? { ref: a.ref } : {}) });
      const user = signed ? policy.approvers.find(u => u.id === a.approverId)
        : policy.approvers.find(u => u.platformIds.some(p => p.toLowerCase().startsWith('github:') ? p.toLowerCase() === a.platformId.toLowerCase() : p === a.platformId));
      if (!user) { fail('AUTH-UNKNOWN-APPROVER'); continue; }
      const key = signed && user.keys.find(k => k.keyId === a.keyId);
      if (signed && !key) { fail('AUTH-UNKNOWN-KEY'); continue; }
      if (signed && smallOrder(key.publicKey)) { fail('AUTH-MALFORMED-KEY'); continue; }
      if (signed && !signatureValid(a, key.publicKey)) { fail('AUTH-BAD-SIGNATURE'); continue; }
      if (a.changeId !== change.changeId) { fail('AUTH-WRONG-CHANGE'); continue; }
      const issued = Date.parse(a.issuedAt);
      if (signed && Date.parse(a.expiresAt) - issued > maxAge) { fail('AUTH-WINDOW-TOO-LONG'); continue; }
      if (issued > now) { fail('AUTH-NOT-YET-VALID'); continue; }
      if (signed ? now >= Date.parse(a.expiresAt) : now > issued + maxAge) { fail('AUTH-EXPIRED'); continue; }
      if (a.subjectDigest !== digest) { fail('AUTH-STALE-SUBJECT'); continue; }
      if (a.policyDigest !== P) { fail('AUTH-STALE-POLICY'); continue; }
      if (!user.roles.some(r => roles.includes(r))) { fail('AUTH-ROLE-MISSING'); continue; }
      const actors = subject.actors.map(x => x.toLowerCase());
      if (user.platformIds.some(p => actors.includes(p.toLowerCase()))) { fail('SOD-APPROVER-IS-AUTHOR'); continue; }
      if (boundStages.some(s => entryOf(s)?.producer.id === user.id)) { fail('SOD-APPROVER-IS-PRODUCER'); continue; }
      if (signed) validSigned.push(a);
      if (a.decision === 'reject') { rejected = true; continue; }
      if (!counted.includes(user)) { counted.push(user); count++; }
    }
    return { count, rejected, counted };
  };

  if (change.riskOverride) {
    const o = change.riskOverride;
    if (overrideBlocked || policyChange) add({ code: 'RISK-OVERRIDE-REFUSED' });
    else {
      const auth = authority('risk-override', policy.risk.overrideRoles, [], subjectDigest(ctx, 'risk-override', tier));
      if (auth.count >= 1 && !auth.rejected) tier = o.tier; else add({ code: 'RISK-OVERRIDE-UNAUTHORIZED' });
    }
  }

  // Step 6: decisions.
  for (const d of change.decisions) {
    if (d.kind === 'blocking-question' && d.status === 'open') add({ code: 'DEC-BLOCKING-OPEN', ref: d.id });
    if (d.kind === 'assumption' && d.status === 'rejected') add({ code: 'DEC-ASSUMPTION-REJECTED', ref: d.id });
    if (d.kind === 'assumption' && d.status === 'open') add({ code: 'DEC-ASSUMPTION-OPEN', ref: d.id });
  }

  // Step 6a: lifecycle replay (§2.7).
  const life = replay(change.events, policy, lc, now);
  const stageCodes = new Map(policy.stages.map(s => [s.id, []]));
  const stageFinding = f => { add(f); stageCodes.get(f.stage)?.push(f.code); };
  if (life.invalid) add({ code: 'LIF-EVENT-INVALID', ref: String(life.invalid.at), detail: life.invalid.detail });
  else {
    life.findings.forEach(stageFinding);
    for (const s of policy.stages) {
      const st = life.stages[s.id];
      if (st.state !== 'submitted') stageFinding({ code: 'LIF-STAGE-NOT-SUBMITTED', stage: s.id });
      const e = entryOf(s.id), last = st.lastSubmit;
      if (last && (!e || e.producer.kind !== last.actor.kind || e.producer.id !== last.actor.id || e.deliverable.sha256 !== last.deliverableSha256)) {
        stageFinding({ code: 'LIF-SUBMIT-MISMATCH', stage: s.id });
      }
    }
  }

  // Step 7: stages in dependency order.
  const gates = [];
  for (const s of policy.stages) {
    const e = entryOf(s.id);
    if (!e) stageFinding({ code: 'STG-MISSING', stage: s.id });
    else if (!fileOf(e)) stageFinding({ code: 'STG-DELIVERABLE-MISSING', stage: s.id });
    else if (sha(fileOf(e)) !== e.deliverable.sha256) stageFinding({ code: 'STG-DIGEST-MISMATCH', stage: s.id });
    for (const d of s.dependsOn) if (stageCodes.get(d).length) stageFinding({ code: 'STG-DEPENDENCY-BLOCKED', stage: s.id, ref: d });
    const persona = policy.personas.find(p => p.id === s.persona);
    if (e) {
      if (!persona.fills.includes(e.producer.kind)) stageFinding({ code: 'PER-FILL-NOT-ALLOWED', stage: s.id });
      for (const c of e.sources) if (!persona.sources.includes(c.sourceId)) stageFinding({ code: 'SRC-NOT-ALLOWED', stage: s.id, ref: c.sourceId });
      for (const src of policy.sources) if (src.mandatoryFor.includes(s.persona) && !e.sources.some(c => c.sourceId === src.id)) stageFinding({ code: 'SRC-MANDATORY-MISSING', stage: s.id, ref: src.id });
      for (const r of s.reviews) if (entryOf(r)?.producer.id === e.producer.id) stageFinding({ code: 'SOD-REVIEWER-IS-AUTHOR', stage: s.id });
    }
    for (const id of s.requiredChecks[tier]) {
      const r = checks.results.find(x => x.checkId === id);
      if (!r) stageFinding({ code: 'CHK-MISSING', stage: s.id, ref: id });
      else if (r.outcome !== 'passed') stageFinding({ code: 'CHK-NOT-PASSED', stage: s.id, ref: id });
    }
    const returns = life.invalid ? 0 : life.stages[s.id].returns;
    const human = s.gate.mode[tier] === 'human' || e?.escalate || returns > lc.maxReturns ||
      change.decisions.some(d => d.kind === 'blocking-question' && d.stage === s.id);
    const required = human ? Math.max(s.gate.minApprovals[tier], returns > lc.maxReturns ? 1 : 0) : 0;
    let count = 0;
    if (human) {
      const auth = authority(s.gate.id, s.gate.approverRoles, [s.id, ...deps(s.id)], subjectDigest(ctx, s.gate.id, tier));
      count = auth.count;
      if (auth.rejected) stageFinding({ code: 'GATE-REJECTED', gateId: s.gate.id, stage: s.id });
      if (count < required) stageFinding({ code: 'GATE-APPROVALS-MISSING', gateId: s.gate.id, stage: s.id });
    }
    gates.push({ gateId: s.gate.id, mode: human ? 'human' : 'auto', status: stageCodes.get(s.id).length ? 'blocked' : 'passed', returns });
  }

  // Step 8: final gate.
  const finalCodes = [];
  const auth = authority(fg.id, fg.approverRoles, policy.stages.map(s => s.id), subjectDigest(ctx, fg.id, tier));
  if (auth.rejected) finalCodes.push({ code: 'GATE-REJECTED', gateId: fg.id });
  if (auth.count < fg.minApprovals[tier]) finalCodes.push({ code: 'GATE-APPROVALS-MISSING', gateId: fg.id });
  if (policyChange && !auth.counted.some(u => u.roles.some(r => policy.risk.policyOwnerRoles.includes(r)))) finalCodes.push({ code: 'GATE-POLICY-OWNER-MISSING', gateId: fg.id });
  finalCodes.forEach(add);
  gates.push({ gateId: fg.id, mode: 'human', status: finalCodes.length ? 'blocked' : 'passed', returns: 0 });

  // Proof of order (§2.7), merge phase: always computed (gate status shows it), blocks only with
  // strict sequencing. Signed approvals count only when they would count for the gate (valid ones).
  const order = Object.fromEntries(policy.stages.map(s => [s.id, 'not-applicable']));
  if (!life.invalid) {
    const isRecord = p => p.startsWith(recordRel) && (changeFiles.includes(p) || declared.has(p) || /^approvals\/[^/]+\.json$/.test(p.slice(recordRel.length)));
    const firstCode = subject.commits.findIndex(c => c.changedPaths.some(p => !isRecord(p.path)));
    const producers = policy.stages.filter(s => s.subject === 'tree' && !s.reviews.length);
    const ds = new Set(producers.flatMap(s => [...deps(s.id)]).filter(id => stageById(id).subject === 'deliverable'));
    for (const d of policy.stages.filter(s => ds.has(s.id))) {
      let ok = true;
      if (firstCode >= 0) {
        const path = recordRel + entryOf(d.id)?.deliverable.path;
        const firstD = subject.commits.findIndex(c => c.changedPaths.some(p => p.path === path && ['A', 'M'].includes(p.status)));
        ok = firstD >= 0 && firstD < firstCode;
        if (ok && gates.find(x => x.gateId === d.gate.id).mode === 'human') {
          const early = new Set(validSigned.filter(a => a.gateId === d.gate.id).filter(a => {
            const p = recordRel + a.ref;
            let last = -1; subject.commits.forEach((c, i) => { if (c.changedPaths.some(x => x.path === p)) last = i; });
            return last >= 0 && last < firstCode;
          }).map(a => a.approverId));
          ok = early.size >= Math.max(1, d.gate.minApprovals[tier]);
        }
      }
      order[d.id] = ok ? 'ok' : 'violated';
      if (!ok && lc.sequencing === 'strict') add({ code: 'LIF-ORDER-CODE-BEFORE-DESIGN', stage: d.id });
    }
  }

  // Step 9: adapters.
  const policyPR = subject.changedPaths.some(p => p.path === request.policyPath && p.status !== 'D') && files.has(repo + request.policyPath);
  const want = policyPR ? sha(files.get(repo + request.policyPath)) : P;
  for (const { path } of policy.adapters) {
    const t = text(repo + path);
    if (t !== undefined && !t.split('\n').some(l => l.includes('aip-policy-digest: ' + want))) add({ code: 'ADP-STALE', ref: path, ...(policyPR ? { detail: 'head-policy' } : {}) });
  }
  const subjects = Object.fromEntries([...policy.stages.map(s => s.gate.id), fg.id, ...(change.riskOverride ? ['risk-override'] : [])]
    .map(g => [g, subjectDigest(ctx, g, tier)]));
  // gate status (§8): the log is valid unless it has LIF-EVENT-INVALID or LIF-SUBMIT-MISMATCH;
  // exit 0 when valid. A change in progress is valid.
  const valid = !life.invalid && !findings.some(f => f.code === 'LIF-SUBMIT-MISMATCH');
  const status = { exit: valid ? 0 : 4, valid, stages: valid ? policy.stages.map(s => ({ stage: s.id, state: life.stages[s.id].state, order: order[s.id] })) : [] };
  return out({ tier, gates, subjects, status, context: { policy, change, request, lc, now, changeDir } });
}

// gate event (§8): the proposed event of an event request as the next event of the log. Returns
// {exit, legal, findings}. Covers the rules the vectors use: lifecycle legality and the persona and
// independence findings of the new event.
export function evaluateEvent(files, path) {
  const base = evaluate(files);
  if (!base.context) return { exit: 4, legal: false, findings: base.findings };
  const { policy, change, lc, now, changeDir } = base.context;
  const r = strictJSON(files.get(path).toString('utf8'));
  if (r.schemaVersion !== 'g1-event-request-1') return { exit: 4, legal: false, findings: [{ code: 'SCHEMA-VERSION-UNSUPPORTED' }] };
  const prev = change.events.length ? sha(eventLine(change.events.at(-1))) : '0'.repeat(64);
  const e = { seq: change.events.length + 1, type: r.type, stage: r.stage, actor: r.actor, at: r.at, prev };
  for (const k of ['to', 'target', 'reason']) if (r[k] !== undefined) e[k] = r[k];
  if (r.type === 'submit') {
    const rel = r.deliverable ?? change.stages.find(s => s.stage === r.stage)?.deliverable.path;
    e.deliverableSha256 = sha(files.get(changeDir + rel) ?? '');
  }
  const before = replay(change.events, policy, lc, now);
  if (before.invalid) return { exit: 4, legal: false, findings: [{ code: 'LIF-EVENT-INVALID', ref: String(before.invalid.at), detail: before.invalid.detail }] };
  const after = replay([...change.events, e], policy, lc, now);
  if (after.invalid) return { exit: 4, legal: false, findings: [{ code: 'LIF-EVENT-INVALID', ref: String(after.invalid.at), detail: after.invalid.detail }] };
  const fresh = after.findings.slice(before.findings.length);
  return fresh.length ? { exit: 4, legal: false, findings: fresh } : { exit: 0, legal: true, findings: [] };
}

function eventsDigest({ change, deps }, stageId) {
  const own = deps(stageId);
  const concerning = change.events.filter(e => e.stage === stageId ||
    (e.type === 'return' && (e.target === stageId || own.has(e.target))) || (e.type === 'reopen' && own.has(e.stage)));
  return sha(lines(['AIP-G1-EVENTS', stageId, ...concerning.map(e => sha(eventLine(e)))]));
}

export function subjectDigest(ctx, gateId, tier) {
  const { policy, change, subject, deps, entryOf, fileOf } = ctx;
  const items = {};
  const bind = id => { items['deliverable:' + id] = sha(fileOf(entryOf(id)) ?? ''); };
  if (gateId === policy.finalGate.id) {
    policy.stages.forEach(s => bind(s.id));
    Object.assign(items, { base: subject.baseCommit, tree: subject.contentTree, decisions: decisionsDigest(change.decisions), risk: tier, policy: ctx.P });
    ctx.parents.forEach(({ bytes }, n) => { items['layer:' + n] = sha(bytes); });
  } else if (gateId === 'risk-override') {
    Object.assign(items, { tier: change.riskOverride.tier, 'reason-sha256': sha(change.riskOverride.reason), base: subject.baseCommit, tree: subject.contentTree });
  } else {
    const s = policy.stages.find(x => x.gate.id === gateId);
    [s.id, ...deps(s.id)].forEach(bind);
    items['events:' + s.id] = eventsDigest(ctx, s.id);
    if (s.subject === 'tree') Object.assign(items, { base: subject.baseCommit, tree: subject.contentTree });
    const ds = change.decisions.filter(d => d.stage === s.id);
    if (ds.length) items['decisions:' + s.id] = decisionsDigest(ds);
  }
  return sha(lines(['AIP-G1-SUBJECT', change.changeId, gateId, ...Object.keys(items).sort(byBytes).map(k => k + '\t' + items[k])]));
}

// §2.7 replay. Returns {invalid: {at, detail}} or {stages, findings}.
function replay(events, policy, lc, now) {
  const stages = Object.fromEntries(policy.stages.map(s => [s.id, { state: 'pending', holder: null, since: 0, before: 'pending', returns: 0, lastSubmit: null, submitters: new Set() }]));
  const dependents = id => policy.stages.filter(s => { const seen = new Set(); const walk = x => { for (const d of policy.stages.find(y => y.id === x).dependsOn) if (!seen.has(d)) { seen.add(d); walk(d); } }; walk(s.id); return seen.has(id); }).map(s => s.id);
  const upstream = id => { const s = policy.stages.find(x => x.id === id); const seen = new Set(s.reviews); const walk = x => { for (const d of policy.stages.find(y => y.id === x).dependsOn) if (!seen.has(d)) { seen.add(d); walk(d); } }; walk(id); return seen; };
  const actorOK = a => a && ['human', 'agent'].includes(a.kind) && ID.test(a.id) && (a.tool === undefined || ID.test(a.tool));
  const findings = [];
  let prev = '0'.repeat(64), prevAt = -Infinity;
  const required = { to: ['handoff'], target: ['return'], deliverableSha256: ['submit'] };
  for (let i = 0; i < events.length; i++) {
    const e = events[i], at = i + 1;
    const bad = detail => ({ invalid: { at, detail } });
    if (at > 2000) return bad('log-too-long');
    if (e.seq !== at) return bad('seq');
    if (e.prev !== prev) return bad('prev');
    if (!['claim', 'handoff', 'release', 'submit', 'return', 'reopen'].includes(e.type)) return bad('type');
    if (!stages[e.stage]) return bad('stage-unknown');
    if (!actorOK(e.actor)) return bad('actor');
    if (!TIME.test(e.at)) return bad('time-format');
    const t = Date.parse(e.at);
    if (t < prevAt) return bad('time-order');
    if (t > now + 300000) return bad('time-future');
    for (const [field, check] of [['to', () => actorOK(e.to) || 'to'], ['target', () => !!stages[e.target] || 'target-unknown'],
      ['deliverableSha256', () => SHA.test(e.deliverableSha256) || 'digest-format']]) {
      const need = required[field].includes(e.type);
      if (need && e[field] === undefined) return bad('field-required:' + field);
      if (!need && e[field] !== undefined) return bad('field-forbidden:' + field);
      if (need) { const r = check(); if (r !== true) return bad(r); }
    }
    if (e.reason !== undefined && !reasonOK(e.reason)) return bad('reason-invalid');
    if (['handoff', 'release', 'return', 'reopen'].includes(e.type) && e.reason === undefined) return bad('reason-required');
    const s = stages[e.stage], holds = s.holder?.id === e.actor.id;
    const persona = policy.personas.find(p => p.id === policy.stages.find(x => x.id === e.stage).persona);
    switch (e.type) {
      case 'claim': {
        if (s.state === 'claimed') {
          if (holds) return bad('state:claimed');
          if (!(t > s.since + lc.claimTtlHours * 3600000)) return bad('claim-not-stale');
        } else if (s.state === 'submitted') return bad('state:submitted');
        else {
          const dep = policy.stages.find(x => x.id === e.stage).dependsOn.find(d => stages[d].state !== 'submitted');
          if (dep) return bad('dependency:' + dep);
          s.before = s.state;
        }
        Object.assign(s, { state: 'claimed', holder: e.actor, since: t });
        break;
      }
      case 'handoff':
        if (s.state !== 'claimed') return bad('state:' + s.state);
        if (!holds) return bad('not-holder');
        if (e.to.id === s.holder.id) return bad('handoff-to-self');
        Object.assign(s, { holder: e.to, since: t });
        break;
      case 'release':
        if (s.state !== 'claimed') return bad('state:' + s.state);
        if (!holds) return bad('not-holder');
        Object.assign(s, { state: s.before, holder: null });
        break;
      case 'submit':
        if (s.state !== 'claimed') return bad('state:' + s.state);
        if (!holds) return bad('not-holder');
        Object.assign(s, { state: 'submitted', holder: null, lastSubmit: e });
        s.submitters.add(e.actor.id);
        break;
      case 'return': {
        if (s.state !== 'claimed') return bad('state:' + s.state);
        if (!holds) return bad('not-holder');
        if (e.target === e.stage || !upstream(e.stage).has(e.target)) return bad('target-not-upstream');
        if (stages[e.target].state !== 'submitted') return bad('target-not-submitted');
        for (const id of new Set([e.target, ...dependents(e.target), e.stage])) if (stages[id].state !== 'pending') Object.assign(stages[id], { state: 'returned', holder: null });
        stages[e.target].returns++;
        break;
      }
      case 'reopen':
        if (s.state !== 'submitted') return bad('state:' + s.state);
        if (s.lastSubmit.actor.id !== e.actor.id) return bad('not-last-submitter');
        for (const id of [e.stage, ...dependents(e.stage)]) if (stages[id].state !== 'pending') Object.assign(stages[id], { state: 'returned', holder: null });
        break;
    }
    if (['claim', 'submit'].includes(e.type) && !persona.fills.includes(e.actor.kind)) findings.push({ code: 'PER-FILL-NOT-ALLOWED', stage: e.stage });
    if (e.type === 'submit') {
      const me = policy.stages.find(x => x.id === e.stage);
      for (const r of me.reviews) if (stages[r].submitters.has(e.actor.id)) findings.push({ code: 'SOD-REVIEWER-IS-AUTHOR', stage: e.stage });
      for (const x of policy.stages) if (x.reviews.includes(e.stage) && stages[x.id].submitters.has(e.actor.id)) findings.push({ code: 'SOD-REVIEWER-IS-AUTHOR', stage: x.id });
    }
    prev = sha(eventLine(e)); prevAt = t;
  }
  return { stages, findings };
}

// §2.6 rows used by the vectors: stages and gates, final gate, rules, protected paths, lifecycle.
function checkLayers(parent, child, n, add) {
  const w = el => add({ code: 'POL-LAYER-WEAKENED', ref: `layer:${n}/${el}` });
  const sub = (a, b) => a.every(x => b.includes(x));
  for (const ps of parent.stages) {
    const cs = child.stages.find(s => s.id === ps.id);
    if (!cs) { w('stage:' + ps.id); continue; }
    for (const t of TIERS) {
      if (ps.gate.mode[t] === 'human' && cs.gate.mode[t] !== 'human') w(`stage:${ps.id}.gate.mode.${t}`);
      if (cs.gate.minApprovals[t] < ps.gate.minApprovals[t]) w(`stage:${ps.id}.gate.minApprovals.${t}`);
    }
  }
  for (const t of TIERS) if (child.finalGate.minApprovals[t] < parent.finalGate.minApprovals[t]) w('finalGate.minApprovals.' + t);
  if (RANK[child.risk.default] < RANK[parent.risk.default]) w('risk.default');
  for (const pr of parent.risk.rules) {
    const cr = child.risk.rules.find(r => r.id === pr.id);
    if (!cr) w('rule:' + pr.id);
    else { if (RANK[cr.tier] < RANK[pr.tier]) w(`rule:${pr.id}.tier`); if (!sub(pr.paths, cr.paths)) w(`rule:${pr.id}.paths`); }
  }
  for (const cr of child.risk.rules) if (!parent.risk.rules.some(r => r.id === cr.id) && RANK[cr.tier] < RANK[parent.risk.default]) w(`rule:${cr.id}.tier`);
  for (const p of parent.protectedPaths) if (!child.protectedPaths.includes(p)) w('protectedPaths:' + p);
  const v = (doc, k, d) => doc.lifecycle?.[k] ?? d;
  if (v(child, 'maxReturns', 3) > v(parent, 'maxReturns', 3)) w('lifecycle.maxReturns');
  if (v(child, 'claimTtlHours', 72) > v(parent, 'claimTtlHours', 72)) w('lifecycle.claimTtlHours');
  if (v(parent, 'sequencing', 'recorded') === 'strict' && v(child, 'sequencing', 'recorded') !== 'strict') w('lifecycle.sequencing');
  if ((child.approvalMaxAgeDays ?? 30) > (parent.approvalMaxAgeDays ?? 30)) w('approvalMaxAgeDays');
}
