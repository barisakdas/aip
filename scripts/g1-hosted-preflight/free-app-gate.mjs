import { attachRejections, permitPublication, checkInventory, checkFreshness, inventoryTrust, parseInventory,
  holdInventoryLock, assertUnlocked, lockRefusal } from './retained-rejections.mjs';
import { execFileSync } from 'node:child_process';
import { createHash, createPrivateKey, sign } from 'node:crypto';
import { realpathSync, renameSync, readFileSync, writeFileSync } from 'node:fs';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const oid = /^[a-f0-9]{40}$/;
const sha256 = /^[a-f0-9]{64}$/;
const context = 'AIP G1 pilot / trusted verifier';
const marker = 'pilot/ISOLATED-G1-PILOT';
const policy = '.ai/standards/aip-governance.json';
const pilot = 'barisakdas/aip-g1-free-pilot-20261211';
const launcher = 'Invoke-PilotCheck.ps1';

function abort(message) { throw new Error(message); }
function assert(value, message) { if (!value) abort(message); }
const digest = (path) => createHash('sha256').update(readFileSync(path)).digest('hex');
const outside = (child, parent) => isAbsolute(relative(parent, child)) || relative(parent, child).startsWith('..' + sep);
const timestamp = () => Math.floor(Date.now() / 1000);

function appJWT(id, path) {
  const now = timestamp();
  const encode = (v) => Buffer.from(JSON.stringify(v)).toString('base64url');
  const unsigned = [encode({ alg: 'RS256', typ: 'JWT' }),
    encode({ iat: now - 60, exp: now + 480, iss: id })].join('.');
  return unsigned + '.' + sign('RSA-SHA256', Buffer.from(unsigned), createPrivateKey(readFileSync(path)))
    .toString('base64url');
}

async function api(path, token, method = 'GET', payload, timeout = 20_000) {
  const response = await fetch('https://api.github.com/' + path, {
    method, redirect: 'error', signal: AbortSignal.timeout(timeout),
    headers: { accept: 'application/vnd.github+json', ...(token && { authorization: 'Bearer ' + token }),
      'content-type': 'application/json', 'x-github-api-version': '2026-03-10' },
    ...(payload === undefined ? {} : { body: JSON.stringify(payload) }),
  });
  if (!response.ok) {
    const error = new Error('GitHub request refused');
    error.status = response.status;
    error.retryAfter = response.headers.get('retry-after');
    throw error;
  }
  return response.json();
}

// Only GET of the original check id is retried. The POST may already have succeeded.
async function readCheck(path, token) {
  const deadline = performance.now() + 10_000;
  for (let attempt = 1; attempt <= 3; attempt++) {
    const remaining = Math.floor(deadline - performance.now());
    assert(remaining > 0, 'readback deadline exceeded');
    if (run) checkpoint('read-check', { readbackAttempt: attempt });
    try {
      const check = await api(path, token, 'GET', undefined, Math.min(3000, remaining));
      assert(performance.now() < deadline, 'readback deadline exceeded');
      return check;
    } catch (err) {
      if (run) checkpoint('read-check', { lastReadbackErrorHttp: err.status ?? null });
      const transient = [404, 408, 429, 500, 502, 503, 504].includes(err.status) ||
        err.name === 'TimeoutError' ||
        ['ECONNRESET', 'ETIMEDOUT', 'EAI_AGAIN', 'UND_ERR_SOCKET'].includes(err.cause?.code);
      const wait = Math.max(250 * attempt, Number(err.retryAfter ?? 0) * 1000);
      if (!transient || attempt === 3 || !(performance.now() + wait < deadline)) throw err;
      await delay(wait);
    }
  }
}

function verifyLauncher(record, scripts) {
  assert(record.launcher === launcher &&
    record.launcherSha256 === digest(join(scripts, '..', launcher)) &&
    record.manifestSha256 === digest(join(scripts, '..', 'SHA256SUMS')), 'launcher or package mismatch');
}

function verifyPins(record, scripts, verifier) {
  verifyLauncher(record, scripts);
  const config = JSON.parse(readFileSync(join(scripts, 'layered-config.json')));
  assert(digest(verifier) === record.verifierSha256 &&
    digest(join(scripts, 'g1-policy-preflight.exe')) === record.preflightSha256 &&
    config.preflightSha256 === record.preflightSha256 && oid.test(record.policySourceCommit) &&
    config.policySourceCommit === record.policySourceCommit && record.parents.length === 2 &&
    config.parents.length === 2 && config.parents.every((p, i) => sha256.test(p.sha256) &&
      p.path === record.parents[i].path && p.sha256 === record.parents[i].sha256), 'trust inputs changed');
}

async function verifySource(record) {
  const source = await api('repos/barisakdas/aip-g1-pilot-policy-source/git/ref/heads/main');
  assert(source.object?.sha === record.policySourceCommit, 'policy source moved');
}

function verifyRevision(pr, record) {
  assert(pr.number === record.pr && pr.state === 'open' &&
    pr.head?.sha === record.head && oid.test(record.reportedBase) && pr.base?.sha === record.reportedBase &&
    pr.base.ref === 'main' && pr.head.ref === record.headRef && /^pilot\/[a-z0-9-]+$/.test(record.headRef) &&
    pr.base.repo?.full_name === pilot && pr.head.repo?.full_name === pilot, 'reviewed revision moved');
}

// The published check output, for success and failure alike. run.json is written by the operator and
// nothing signs it, so the inventory values the custodian and the auditor compare with their own
// signing log are published here, on GitHub, as well.
function checkSummary(record) {
  const lines = ['Base: ' + record.base, 'Head: ' + record.head, 'Verifier SHA-256: ' + record.verifierSha256,
    'Policy SHA-256: ' + record.policySha256, 'Codes: ' + record.codes.join(', ')];
  const r = record.rejections;
  lines.push('Inventory sequence: ' + r.sequence, 'Inventory SHA-256: ' + r.sha256,
    'Custodian key SHA-256: ' + record.custodianKeySha256, 'First inventory: ' + (record.firstInventory === true),
    'Previous sequence: ' + (r.previousSequence ?? 'none'), 'Mark ID: ' + r.markId);
  return lines.join('\n');
}

// Public pilot GETs only. Do not update the receipt or use the App key in this path.
async function ready([number, directory, store, inventory, custodianKey, markDirectory, ...extra]) {
  assert(!extra.length && /^[1-9][0-9]*$/.test(number), 'invalid readiness arguments');
  const record = JSON.parse(readFileSync(join(directory, 'run.json')));
  assert(record.schemaVersion === 'g1-pilot-run-1' && record.mode === 'app' &&
    record.repository === pilot && record.appId === 6166318 && record.pr === Number(number) &&
    record.stage === 'complete' && record.result === 'published' && record.publication === 'confirmed' &&
    record.conclusion === 'success' && record.gate === 'pass' && record.policyResult === 'valid' &&
    Number.isSafeInteger(record.checkId) && record.checkId > 0 && oid.test(record.base) &&
    oid.test(record.head) && sha256.test(record.policySha256) && sha256.test(record.proposedSha256),
  'no confirmed success');
  const scripts = import.meta.dirname;
  const inv = parseInventory(inventory);
  assert(record.rejectStoreConfigured===true && record.rejectInventory===inventory &&
    record.rejections?.status==='checked' && record.rejections.count===0 &&
    record.rejections.sha256===inv.digest && record.rejections.sequence===inv.sequence &&
    record.custodianKey===custodianKey, 'retention mode changed');
  // Before any GET: the pinned key, the mark location, the custodian's latest signed token, the store
  // and the recorded mark must agree.
  const trust = inventoryTrust({ repository: pilot, pr: number, key: custodianKey,
    keySha256: record.custodianKeySha256, markDirectory });
  assert(record.rejections.markId === trust.markId, 'inventory mark location changed');
  checkInventory(store,number,[directory],inventory,trust,'exact');
  // A held lock means a publication may be between its final check and its POST, or a run stopped
  // there. Ready does not take or remove it and refuses, before the first GET and after the last.
  assertUnlocked(trust);
  const verifier = join(scripts, 'aip-verifier.exe');
  verifyPins(record, scripts, verifier);
  const path = 'repos/' + pilot;
  for (const [ref, pin] of [[record.base, record.policySha256], [record.head, record.proposedSha256]]) {
    const blob = await api(path + '/contents/' + policy + '?ref=' + ref);
    assert(blob.type === 'file' && blob.encoding === 'base64' && blob.path === policy &&
      createHash('sha256').update(Buffer.from(blob.content, 'base64')).digest('hex') === pin,
    'policy digest changed');
  }
  const check = await readCheck(path + '/check-runs/' + record.checkId);
  verifyCheck(check, record.checkId, {
    head: record.head, external: [1492535544, number, record.base, record.head].join(':'), conclusion: 'success',
  });
  assert(check.output?.summary === checkSummary(record), 'check summary mismatch');
  await verifySource(record);
  const pr = await api(path + '/pulls/' + number);
  verifyRevision(pr, record);
  assert(pr.draft === false && pr.mergeable_state === 'clean', 'PR not clean');
  // The operator may keep only the evidence directory. Verify the exact pair remotely too.
  const diff = await api(path + '/compare/' + record.base + '...' + record.head + '?per_page=1');
  assert(diff.status === 'ahead' && diff.ahead_by > 0 && diff.behind_by === 0 &&
    diff.base_commit?.sha === record.base && diff.merge_base_commit?.sha === record.base,
  'head does not include the reviewed main');
  const main = await api(path + '/git/ref/heads/main');
  assert(main.object?.sha === record.base, 'main moved');
  verifyPins(record, scripts, verifier);
  assertUnlocked(trust);
  checkInventory(store,number,[directory],inventory,trust,'exact');
  console.log('Ready at observed base ' + record.base + ' and head ' + record.head + '. No merge requested.');
}

function git(repo, ...args) {
  return execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8', timeout: 8_000 }).trim();
}

function node(script, args, env) {
  return execFileSync(process.execPath, [script, ...args], {
    env, encoding: 'utf8', timeout: 120_000, stdio: ['ignore', 'pipe', 'ignore'],
  });
}

// The protected template owns the entire evidence contract and exclusion set.
export function writeActors(evidence, scripts, collected, repository, number, base, head, author, checkout) {
  const actorEvidence = join(evidence, 'actors.json');
  writeFileSync(actorEvidence, JSON.stringify(collected) + '\n');
  const actors = node(join(scripts, 'make-github-actors.mjs'),
    [actorEvidence, repository, number, base, head, author, '', checkout], process.env);
  assert(actors.trim(), 'missing actors');
  writeFileSync(join(evidence, 'actors.txt'), actors);
}

// Only fixed stages, pins and validated API metadata may enter the shareable receipt.
let receipt, run;
function checkpoint(stage, fields = {}) {
  Object.assign(run, { stage, updatedAt: new Date().toISOString() }, fields);
  writeFileSync(receipt + '.tmp', JSON.stringify(run, null, 2) + '\n');
  renameSync(receipt + '.tmp', receipt);
}

function verifyCheck(check, id, expected) {
  const { head, external, conclusion } = expected;
  assert(Number.isSafeInteger(id) && id > 0 && oid.test(head) &&
    ['success', 'failure'].includes(conclusion), 'invalid check parameters');
  assert(check?.id === id && check.app?.id === 6166318 && check.head_sha === head &&
    check.status === 'completed' && check.conclusion === conclusion && check.name === context &&
    check.external_id === external, 'check identity mismatch');
}

export function verifyPublication(record, observed, expected) {
  verifyCheck(record, record?.id, expected);
  verifyCheck(observed, record.id, expected);
}

// These checks deliberately keep the repository to the public synthetic pilot only.
async function main(argv) {
  const [repository, number, appId, verifierPath, verifierDigest, scriptsDir, baseDir,
    headDir, evidenceDir, store, inventory, custodianKey, markDirectory] = argv;
  assert(argv.length===13 && isAbsolute(store) && isAbsolute(markDirectory ?? '') && parseInventory(inventory) && /^[-A-Za-z0-9]+\/aip-g1-free-pilot-[0-9]{8}$/.test(repository) &&
    /^[1-9][0-9]*$/.test(number) && /^[1-9][0-9]*$/.test(appId) && sha256.test(verifierDigest),
  'expected isolated pilot repository, numeric PR/App, key path, verifier, SHA-256, scripts, base, head and evidence');
  const keyPath = readFileSync(0, 'utf8').replace(/\r?\n$/, '');
  assert(isAbsolute(keyPath) && !/[\r\n]/.test(keyPath), 'invalid key location');
  const [key, verifier, scripts, trusted, head, evidence] = [keyPath, verifierPath, scriptsDir,
    baseDir, headDir, evidenceDir].map((p) => resolve(p));
  assert([key, verifier, scripts, trusted, evidence].every((p) => outside(p, head)) &&
    outside(key, trusted), 'trusted inputs and credentials must remain outside the reviewed checkout');
  const file = join(evidence, 'run.json');
  const initial = JSON.parse(readFileSync(file, 'utf8'));
  verifyLauncher(initial, scripts);
  assert(repository === pilot && appId === '6166318' && initial.publication === 'not-attempted' &&
    initial.schemaVersion === 'g1-pilot-run-1' && initial.mode === 'app' && initial.stage === 'start-bridge' &&
    initial.result === 'running' && initial.policyResult === 'valid' && initial.pr === Number(number) &&
    initial.repository === repository && initial.appId === Number(appId) && initial.verifierSha256 === verifierDigest,
  'missing active launcher receipt');
  receipt = file;
  run = initial;
  checkpoint('trusted-inputs', {rejections:{status:'pending'}});
  assert(initial.rejectStoreConfigured===true && initial.rejectInventory===inventory &&
    initial.custodianKey===custodianKey && typeof initial.firstInventory==='boolean','store configuration mismatch');
  // An unsigned, foreign-signed or replayed token, a missing mark without a declared first run, or a
  // first-run declaration over an existing mark stops before the App key is used or any request is made.
  const trust = inventoryTrust({ repository, pr: number, key: custodianKey, keySha256: initial.custodianKeySha256,
    markDirectory, first: initial.firstInventory });
  // trust.root is a native real path; compare it with native real paths (see readStore). A path that
  // does not exist cannot hold the existing mark directory; the later stages report it missing.
  const real = (p) => { try { return realpathSync.native(p); } catch { return p; } };
  assert([trusted, head, evidence, resolve(store)].every((p) => outside(trust.root, real(p))),
    'inventory mark directory inside a checkout, the evidence or the store');
  checkFreshness(trust,inventory,'start');
  assert(digest(verifier) === verifierDigest, 'pinned verifier digest does not match');
  assert(readFileSync(join(trusted, marker), 'utf8').includes('Disposable pilot'), 'pilot marker missing');
  checkpoint('app-sign');
  const gitHubApp = appJWT(appId, key);
  const path = 'repos/' + repository;
  checkpoint('app-installation');
  const install = await api(path + '/installation', gitHubApp);
  assert(install.app_id === Number(appId) && install.repository_selection === 'selected' &&
    install.suspended_at === null, 'expected an active installation with selected repositories');
  assert(Number.isSafeInteger(install.id), 'installation id missing');
  checkpoint('installation-token', { installationId: install.id });
  const tokenResponse = await api('app/installations/' + install.id + '/access_tokens', gitHubApp, 'POST', {
    repositories: [repository.split('/')[1]], permissions: { checks: 'write', contents: 'read', pull_requests: 'read' },
  });
  const token = tokenResponse.token;
  assert(typeof token === 'string' && token.length > 20, 'no installation token received');
  checkpoint('repository');
  const repo = await api(path, token);
  assert(repo.full_name === repository && repo.private === false && repo.default_branch === 'main' &&
    repo.id === 1492535544, 'unexpected pilot repository or default branch');
  checkpoint('revision');
  const pr = await api(path + '/pulls/' + number, token);
  const baseSHA = (await api(path + '/git/ref/heads/main', token)).object?.sha;
  const headSHA = pr.head?.sha;
  assert(baseSHA === run.base && headSHA === run.head && pr.state === 'open' && oid.test(baseSHA) && oid.test(headSHA) &&
    pr.base?.repo?.full_name === repository && pr.base.ref === 'main' &&
    pr.head?.repo?.full_name === repository && pr.head.ref.startsWith('pilot/') &&
    pr.head.sha === git(head, 'rev-parse', 'HEAD') &&
    pr.base.sha === run.reportedBase && oid.test(run.reportedBase) && baseSHA !== headSHA &&
    baseSHA === git(trusted, 'rev-parse', 'HEAD') &&
    git(trusted, 'status', '--porcelain') === '', 'pilot checkout is not the clean reviewed base/head pair');
  for (const [ancestor, tip] of [[run.reportedBase, baseSHA], [baseSHA, headSHA]]) {
    git(head, '--no-replace-objects', '--no-lazy-fetch', 'merge-base', '--is-ancestor', ancestor, tip);
  }
  const expectedPolicy = execFileSync('git', ['-C', trusted, 'show', baseSHA + ':' + policy]);
  assert(expectedPolicy.equals(readFileSync(join(trusted, policy))), 'policy differs from the protected commit');
  const appEnv = { ...process.env, GH_TOKEN: token };
  checkpoint('push-history');
  const collected = JSON.parse(node(join(scripts, 'collect-push-actors.mjs'),
    [repository, number, baseSHA, headSHA, head], appEnv));
  checkpoint('actors');
  writeActors(evidence, scripts, collected, repository, number, baseSHA, headSHA, pr.user.login, head);
  checkpoint('merge-input');
  node(join(scripts, 'make-pilot-input.mjs'), [baseSHA, headSHA, head, evidence, trusted], process.env);

  const pre = JSON.parse(readFileSync(join(evidence, 'policy-preflight.json'), 'utf8'));
  const pins = run.parents.map(p => p.sha256);
  const matches = (layers, last) => Array.isArray(layers) && layers.length === pins.length + 1 &&
    [...pins, last].every((hash, i) => layers[i]?.sha256 === hash);
  assert(pins.length === 2 && pre.base === baseSHA && pre.head === headSHA &&
    pre.preflightSha256 === run.preflightSha256 && pre.policySourceCommit === run.policySourceCommit &&
    pre.proposedSHA256 === run.proposedSha256 && pre.report.result === 'valid' &&
    matches(pre.report.policyLayers, run.proposedSha256), 'preflight mismatch');
  checkpoint('retained-rejections');
  const rejections = attachRejections({dir:store,inventory,pr:number,head,trusted,evidence,verifier,trust});
  checkpoint('verifier',{rejections});
  let output, exit;
  try {
    output = execFileSync(verifier, ['--json', 'gate', 'check', join(evidence, 'request.json')],
      { encoding: 'utf8', timeout: 30_000 });
    exit = 0;
  } catch (err) {
    if (err.status !== 4) throw err;
    output = err.stdout;
    exit = 4;
  }
  const verdict = JSON.parse(output);
  const result = verdict.data?.result;
  assert(verdict.data?.phase === 'merge' && verdict.data.coverage === 'g1-candidate' &&
    ((exit === 0 && result === 'pass') || (exit === 4 && result === 'blocked')), 'unrecognized G1 result');
  assert(verdict.data.policyDigest === createHash('sha256').update(expectedPolicy).digest('hex') &&
    matches(verdict.data.policyLayers, verdict.data.policyDigest), 'effective policy mismatch');
  writeFileSync(join(evidence, 'verdict.json'), output);
  checkpoint('refresh-pr', { gate: result, codes: verdict.data.codes, policySha256: verdict.data.policyDigest,
    headRef: pr.head.ref });
  permitPublication(rejections,verdict.data);
  if (number === '8') {
    assert(result === 'blocked' && verdict.data.codes.includes('GATE-APPROVALS-MISSING'), 'unexpected pilot verdict');
  }
  assert(number !== '9', 'policy rejection case must stop before publication');
  const current = await api(path + '/pulls/' + number, token);
  verifyRevision(current, run);
  verifyPins(run, scripts, verifier);
  assert(digest(join(trusted, policy)) === run.policySha256, 'base policy changed');
  await verifySource(run);
  assert((await api(path + '/git/ref/heads/main', token)).object?.sha === baseSHA, 'main moved before publication');
  const external = [repo.id, number, baseSHA, headSHA].join(':');
  const conclusion = exit === 0 ? 'success' : 'failure';
  // The per-PR lock is held from the final inventory check until the POST has returned or failed, so
  // no other run can raise the mark in between. A held lock stops this run here. A crash inside the
  // window leaves the lock for the RUNBOOK recovery.
  const release = holdInventoryLock(trust);
  let record;
  try {
    // A concurrent run with a newer token, or a changed store, stops this POST.
    checkInventory(store,number,[head,trusted,evidence],inventory,trust,'exact');
    checkpoint('post-check', { publication: 'unconfirmed' });
    record = await api(path + '/check-runs', token, 'POST', {
      name: context, head_sha: headSHA, status: 'completed', conclusion,
      external_id: external,
      output: { title: 'G1 pilot: ' + result, summary: checkSummary(run) },
    });
  } finally {
    release();
  }
  const expected = { head: headSHA, external, conclusion };
  verifyCheck(record, record?.id, expected);
  checkpoint('read-check', { checkId: record.id });
  const observed = await readCheck(path + '/check-runs/' + record.id, token);
  verifyPublication(record, observed, expected);
  checkpoint('write-summary', { publication: 'confirmed', conclusion });
  const summary = { pr: pr.html_url, checkRun: record.html_url, baseSHA, headSHA, appId: record.app.id,
    verifierSHA256: verifierDigest, policySHA256: verdict.data.policyDigest,
    result, rejections, codes: verdict.data.codes, notices: verdict.data.notices.map((n) => n.code) };
  writeFileSync(join(evidence, 'github-check.json'), JSON.stringify(summary, null, 2) + '\n');
  checkpoint('complete', { result: 'published' });
  console.log(JSON.stringify(summary));
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const checking = process.argv[2] === '--ready';
  const task = checking ? ready(process.argv.slice(3)) : main(process.argv.slice(2));
  task.catch((err) => {
    if (run) {
      try { checkpoint(run.stage, { result: 'error', http: err.status ?? null }); } catch { /* retain last atomic checkpoint */ }
    }
    console.error(checking ? 'Readiness not established.' :
      'Pilot stopped at ' + (run?.stage ?? 'start-bridge') + '. See run.json.');
    if (lockRefusal.test(err?.message ?? '')) {
      console.error('Inventory mark lock held: another run for this PR is publishing, or a stopped run left ' +
        'its lock. Do not delete it. Follow the RUNBOOK lock recovery.');
    }
    process.exitCode = 1;
  });
}
