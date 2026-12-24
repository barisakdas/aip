// Synthetic host and fixture-only subject adapter. Real Git and both actor builders.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { collect } from '../collect-push-actors.mjs';
import { writeActors } from '../free-app-gate.mjs';

const [root, base, head] = process.argv.slice(2);
const checkout = join(root, 'graph');
const repository = 'test/pilot', number = '13', repo = { full_name: repository };
const events = JSON.parse(readFileSync(join(root, 'events.json')));
const accounts = new Map([[1, 'writer'], [2, 'updater'], [3, 'approver-one']]);
const user = id => ({ id, type: 'User', login: accounts.get(id) });
// Only the fake API interprets these synthetic addresses. The production
// collector receives account objects and never uses a local Git email as identity.
const rows = git(['rev-list', base + '..' + head]).split(/\r?\n/).map(sha => ({
  sha, author: user(git(['show', '-s', '--format=%ae', sha]) === 'approver-one@example.invalid' ? 3 : 1),
  committer: user(1),
}));
const read = (...args) => {
  if (args[0] === 'repos/test/pilot/pulls/13') return {
    number: 13, state: 'open', user: user(1), commits: rows.length,
    base: { repo, ref: 'main', sha: base }, head: { repo, ref: 'pilot/change', sha: head },
  };
  if (args[0] === '--paginate') {
    if (args.includes('repos/test/pilot/pulls/13/commits')) return [rows];
    assert(args.includes('ref=refs/heads/pilot/change'));
    return [events];
  }
  const id = Number(args[0].match(/^user\/(\d+)$/)[1]);
  return { id, type: 'User', login: accounts.get(id) };
};
const evidence = collect([repository, number, base, head, checkout], read);
const ci = join(import.meta.dirname, '../../../templates/g1/ci');
writeActors(root, ci, evidence, repository, number, base, head, 'writer', checkout);
const actors = readFileSync(join(root, 'actors.txt'), 'utf8').trim().split(/\r?\n/);

// Only this controlled test tree is supported. Keep approval filtering in a separate index.
function git(args, env = process.env) {
  return execFileSync('git', ['-C', checkout, ...args], { env, encoding: 'utf8' }).trimEnd();
}
function diff(from, to) {
  const fields = git(['diff', '--name-status', '--no-renames', '-z', from, to]).split('\0');
  assert.equal(fields.pop(), '');
  const paths = [];
  for (let i = 0; i < fields.length; i += 2) {
    assert.match(fields[i], /^[AM]$/);
    paths.push({ status: fields[i], path: fields[i + 1] });
  }
  return paths;
}
const env = { ...process.env, GIT_INDEX_FILE: join(root, 'subject-index') };
git(['read-tree', head], env);
const approvals = git(['ls-files'], env).split(/\r?\n/).filter(path =>
  /^\.ai\/changes\/chg-0001\/approvals\/[a-z0-9-]+\.json$/.test(path));
if (approvals.length) git(['update-index', '--force-remove', '--', ...approvals], env);
const commits = git(['rev-list', '--reverse', '--topo-order', base + '..' + head]).split(/\r?\n/);
const subject = {
  schemaVersion: 'g1-subject-1', actors, baseCommit: base, headCommit: head,
  headTree: git(['rev-parse', head + '^{tree}']), contentTree: git(['write-tree'], env),
  dirty: git(['status', '--porcelain']) !== '', changedPaths: diff(base, head),
  commits: commits.map(commit => ({ commit, changedPaths: diff(commit + '^1', commit) })),
};
if (process.env.AIP_PILOT_BASH) {
  const actual = execFileSync(process.env.AIP_PILOT_BASH, [join(ci, 'make-subject.sh'),
    ...actors.flatMap(a => ['--actor', a]), base, head, checkout],
  { env: { ...process.env, TMPDIR: root.replaceAll('\\', '/') } });
  assert.deepEqual(JSON.parse(actual), subject);
  process.stdout.write(actual);
} else {
  process.stdout.write(JSON.stringify(subject));
}
