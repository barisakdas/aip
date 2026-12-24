import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export function fixture(t, parentCount = 1) {
  const dir = mkdtempSync(join(tmpdir(), 'g1-actors-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const headDir = join(dir, 'head');
  mkdirSync(headDir);
  const git = (args, input) => execFileSync('git', ['-C', headDir, ...args],
    { input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }).trim();
  git(['init', '--quiet', '--initial-branch=main', '--object-format=sha1']);
  // Independent children of the base, followed by one tip with the requested parents.
  const commit = (ref, i, parents) => [
    'commit refs/heads/' + ref, 'mark :' + i, 'committer Test <test@example.invalid> 1700000000 +0000',
    'data 1', String(i), ...parents.map((id, j) => (j ? 'merge :' : 'from :') + id), '',
  ].join('\n');
  const parents = Array.from({ length: parentCount }, (_, i) => i + 2);
  const lines = [commit('main', 1, []), ...parents.map(id => commit('side-' + id, id, [1])),
    commit('main', parentCount + 2, parents)];
  git(['fast-import', '--quiet'], lines.join('\n') + '\ndone\n');
  const [base, ...commits] = git(['rev-list', '--reverse', '--topo-order', 'HEAD']).split(/\r?\n/);
  const head = commits.at(-1);
  const scope = { repository: 'org/project', pullRequest: '42', base, head };
  const user = (id, login) => ({ id, login, type: 'User' });
  const valid = { ...scope, schemaVersion: 'g1-github-actor-evidence-2', complete: true,
    owner: 'Requester', pushers: ['Current', 'earlier', 'EARLIER'],
    attributions: commits.map(sha => ({ sha, author: user(3, 'Writer'),
      committer: user(4, 'Recorder'), webMerge: false })) };
  return { dir, headDir, scope, valid, git };
}
