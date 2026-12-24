import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fixture } from './actor-test-fixture.mjs';

const bash = process.env.AIP_PILOT_BASH ||
  (process.platform === 'win32' ? join(process.env.ProgramFiles, 'Git/bin/bash.exe') : 'bash');

// Extract the entire YAML literal block containing the collector, including set -eu.
function step(file, marker = 'collector=') {
  const lines = readFileSync(join(import.meta.dirname, '..', file), 'utf8').split(/\r?\n/);
  const index = lines.findIndex(line => line.trimStart().startsWith(marker));
  assert(index > 0);
  const start = lines.slice(0, index).findLastIndex(line => /(?:- |run: |bash: )\|$/.test(line));
  assert(start >= 0);
  const indent = lines[start + 1].match(/^ +/)[0];
  const block = [];
  for (const line of lines.slice(start + 1)) {
    if (line && !line.startsWith(indent)) break;
    block.push(line.slice(indent.length));
  }
  return block.join('\n');
}

for (const [platform, file, collector, label] of [
  ['github', 'github/aip-gate.yml', 'collect-github-push-actors', 'GitHub'],
  ['gitlab', 'gitlab/aip-gate.gitlab-ci.yml', 'collect-gitlab-actors', 'GitLab'],
  ['azdo', 'azure/aip-gate.azure-pipelines.yml', 'collect-azdo-actors', 'Azure'],
]) {
  test(platform + ' YAML runs the protected collector and stops on missing or incomplete evidence', t => {
    const { dir, headDir, scope, valid } = fixture(t);
    const trusted = join(dir, 'trusted');
    execFileSync('git', ['clone', '--quiet', '--local', '--no-hardlinks', headDir, trusted]);
    execFileSync('git', ['-C', trusted, 'checkout', '--quiet', '--detach', scope.base]);
    const ci = join(trusted, '.ai/ci');
    mkdirSync(ci, { recursive: true });
    for (const name of ['make-platform-actors.mjs', 'make-github-actors.mjs', 'make-subject.sh']) {
      copyFileSync(join(import.meta.dirname, name), join(ci, name));
    }
    const script = platform === 'github' ?
      step(file) + '\n' + step(file, 'bash trusted/.ai/ci/make-subject.sh') : step(file);
    const run = () => spawnSync(bash, ['-c', script], { cwd: dir, encoding: 'utf8', timeout: 20000,
      env: { ...process.env, RUN: '.', CI_PROJECT_DIR: 'head', REPO: scope.repository,
        REPO_ID: '17', CI_MERGE_REQUEST_PROJECT_ID: '17', CI_MERGE_REQUEST_IID: '42',
        GITLAB_USER_LOGIN: 'trigger', REQUESTED_FOR_ID: 'requester',
        BASE_SHA: scope.base, HEAD_SHA: scope.head, PR_AUTHOR: 'Requester', PR_NUMBER: '42',
        EVENT_PUSHER: 'current', PR_ACTION: 'synchronize', TMPDIR: dir.replaceAll('\\', '/') },
    });
    const missing = run();
    assert.ifError(missing.error);
    assert.equal(missing.status, 1, missing.stderr);
    assert.match(missing.stderr, new RegExp('Protected ' + label + ' collector required'));

    writeFileSync(join(ci, collector), '#!/bin/sh\nset -eu\ncat test-response.json\n', { mode: 0o755 });
    const response = join(dir, 'test-response.json');
    const evidence = platform === 'github' ? valid : {
      ...scope, repository: '17', schemaVersion: 'g1-' + platform + '-actor-evidence-2',
      complete: true, owner: 'owner', pushers: ['sender'],
      attributions: valid.attributions.map(({ sha }) => ({ sha, author: 'writer', committer: 'recorder' })),
    };
    for (const invalid of [{ pushers: ['trigger'] }, { ...evidence, attributions: [] },
      { ...evidence, owner: undefined }, { ...evidence, schemaVersion: 'g1-' + platform + '-actor-evidence-1' }]) {
      writeFileSync(response, JSON.stringify(invalid));
      const denied = run();
      assert.equal(denied.status, 1, denied.stderr);
      assert.equal(readFileSync(join(dir, 'actors.txt'), 'utf8'), '');
    }
    writeFileSync(response, JSON.stringify(evidence));
    const ok = run();
    assert.equal(ok.status, 0, ok.stderr);
    const expected = (platform === 'github' ? ['current', 'earlier', 'recorder', 'requester', 'writer'] :
      ['owner', 'recorder', 'sender', 'writer']).map(name => platform + ':' + name);
    assert.deepEqual(readFileSync(join(dir, 'actors.txt'), 'utf8').trim().split(/\r?\n/), expected);
    assert.deepEqual(JSON.parse(readFileSync(join(dir, 'subject.json'))).actors, expected);
  });
}
