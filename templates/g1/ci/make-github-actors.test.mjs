import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { fixture } from './actor-test-fixture.mjs';

const script = fileURLToPath(new URL('make-github-actors.mjs', import.meta.url));

function run({ dir, headDir, scope }, evidence, sender = 'current') {
  const path = join(dir, 'evidence.json');
  writeFileSync(path, JSON.stringify(evidence));
  return spawnSync(process.execPath, [script, path, scope.repository, scope.pullRequest,
    scope.base, scope.head, 'Requester', sender, headDir], { encoding: 'utf8' });
}

test('rechecks and subsequent events keep previous authenticated actors and both mapped roles', t => {
  const data = fixture(t);
  const expected = 'github:current\ngithub:earlier\ngithub:recorder\ngithub:requester\ngithub:writer\n';
  for (const sender of ['current', '', '--no-event']) {
    const result = run(data, data.valid, sender);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, expected);
  }
  // Attribution or ownership never substitutes for a synchronize sender.
  for (const sender of ['writer', 'recorder', 'requester']) {
    assert.equal(run(data, data.valid, sender).status, 1);
  }
});

const webFlow = { id: 19864447, login: 'web-flow', type: 'User' };

function webFixture(t, parents) {
  const data = fixture(t, parents);
  assert.equal(data.git(['show', '-s', '--format=%P', 'HEAD']).split(' ').length, parents);
  Object.assign(data.valid.attributions.at(-1), { committer: webFlow, webMerge: true });
  return data;
}

function expectRejected(data) {
  const result = run(data, data.valid);
  assert.ifError(result.error);
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.stdout, '');
}

test('template accepts a two-parent web-flow merge and excludes both mapped accounts', t => {
  const data = webFixture(t, 2);
  data.valid.attributions.at(-1).author = { id: 5, login: 'Merger', type: 'User' };
  const result = run(data, data.valid);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.stdout.trim().split('\n'), [
    'github:current', 'github:earlier', 'github:merger', 'github:recorder',
    'github:requester', 'github:web-flow', 'github:writer',
  ]);
});

test('template rejects web-flow as author even on a valid web merge', t => {
  for (const data of [fixture(t), webFixture(t, 2)]) {
    data.valid.attributions.at(-1).author = webFlow;
    expectRejected(data);
  }
});

for (const count of [1, 3]) {
  test('template rejects webMerge with parent count ' + count, t => {
    expectRejected(webFixture(t, count));
  });
}

test('template rejects a moved checkout with the entire reviewed range still available', t => {
  const data = fixture(t);
  data.git(['checkout', '--quiet', '--detach', data.scope.base]);
  assert.equal(data.git(['rev-parse', 'HEAD']), data.scope.base);
  assert.equal(data.git(['rev-list', '--count', data.scope.base + '..' + data.scope.head]), '2');
  expectRejected(data);
});

test('invalid, incomplete, legacy or stale evidence emits no actor list', t => {
  const data = fixture(t);
  const { valid } = data;
  const [first, last] = valid.attributions;
  for (const change of [
    { complete: false }, { head: 'c'.repeat(40) }, { base: 'c'.repeat(40) },
    { repository: 'elsewhere/project' }, { pullRequest: '43' }, { pushers: ['earlier'] },
    { pushers: [] }, { pushers: ['current', 'invalid\n'] }, { attribution: 'current' },
    { schemaVersion: 'g1-github-actor-evidence-1', owner: undefined, attributions: undefined },
    { schemaVersion: 'g1-github-actor-evidence-1' }, { owner: 'other' }, { owner: undefined },
    { attributions: undefined }, { attributions: [last] }, { attributions: [first, first] },
    { attributions: [first, { ...last, sha: 'f'.repeat(40) }] },
    { attributions: [first, last, first] }, { attributions: [first, { ...last, author: null }] },
    { attributions: [first, { ...last, committer: undefined }] },
    { attributions: [first, { ...last, committer: { ...last.committer, type: 'Bot' } }] },
    { attributions: [first, { ...last, webMerge: true }] },
  ]) {
    const result = run(data, { ...valid, ...change });
    assert.equal(result.status, 1, result.stderr);
    assert.equal(result.stdout, '');
  }
});
