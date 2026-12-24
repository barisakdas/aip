import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { writeActors } from './free-app-gate.mjs';
import { tmpdir } from 'node:os';
import { collect, pushAccounts } from './collect-push-actors.mjs';

const ref = 'refs/heads/pilot/test';
const zero = '0'.repeat(40);
function event(before, after, id = 1) {
  return { ref, before, after, actor: { id, type: 'User' },
    activity_type: before === zero ? 'branch_creation' : 'push' };
}

// Import a real graph under a new temporary .git only. Marks are one-based parent indices.
function graph(t, parents, paths = []) {
  const repo = mkdtempSync(join(tmpdir(), 'g1-graph-'));
  t.after(() => rmSync(repo, { recursive: true }));
  const git = (args, input) => execFileSync('git', ['-C', repo, ...args], { input, encoding: 'utf8' });
  git(['init', '--quiet', '--initial-branch=main', '--object-format=sha1']);
  const stream = parents.map((links, i) => [
    'commit refs/heads/main', 'mark :' + (i + 1), 'committer Test <test@example.invalid> ' + (1700000000 + i) + ' +0000',
    'data 1', 'x', ...links.map((id, j) => (j ? 'merge :' : 'from :') + id),
    ...(i === 1 ? paths.flatMap(path => ['M 100644 inline ' + path, 'data 1', 'x']) : []), '',
  ].join('\n')).join('\n');
  git(['fast-import', '--quiet', '--export-marks=marks'], stream + '\ndone\n');
  const ids = readFileSync(join(repo, 'marks'), 'utf8').trim().split(/\r?\n/).map(row => row.split(' ')[1]);
  assert.equal(new Set(ids).size, parents.length);
  return { repo, ids };
}

function updated(t, paths) {
  const { repo, ids: [old, work, base, head] } = graph(t, [[], [1], [1], [2, 3]], paths);
  const events = [event(zero, old), event(old, work), event(work, head, 2)];
  return { repo, old, work, base, head, events,
    check: (pages, target = base) => pushAccounts(pages, ref, target, head, repo) };
}

test('original base and merged newer base both include the update-only pusher', t => {
  const { check, old, work, events, repo, base, head } = updated(t);
  assert.deepEqual(check([events], old), [1, 2]);
  assert.deepEqual(check([events]), [1, 2]);
  const repository = 'test/pilot', args = [repository, '13', base, head, repo];
  const read = (path, ...rest) => {
    if (rest.includes('repos/test/pilot/pulls/13/commits')) {
      return [[work, head].map(sha => ({ sha, author: read('user/1'), committer: read('user/1') }))];
    }
    if (path === '--paginate') return [events];
    if (path.startsWith('user/')) {
      const id = Number(path.slice(5));
      return { id, login: 'User-' + id, type: 'User' };
    }
    const repoInfo = { full_name: repository };
    return { number: 13, state: 'open', user: read('user/1'), commits: 2, base: { sha: base, repo: repoInfo, ref: 'main' },
      head: { sha: head, repo: repoInfo, ref: 'pilot/test' } };
  };
  assert.deepEqual(collect(args, read).pushers, ['user-1', 'user-2']);
  const reported = sha => collect(args, (...params) => {
    const value = read(...params);
    if (value.base) value.base.sha = sha;
    return value;
  });
  assert.equal(reported(old).base, base);
  assert.throws(() => reported(work), /outside main history/);
  assert.throws(() => collect(args, (path, ...rest) => path === 'user/2' ? { ...read(path), type: 'Bot' } : read(path, ...rest)), /non-user/);
});

test('current base must be reachable and creation must already be protected', t => {
  const { check, work, head, events } = updated(t);
  assert.throws(() => check([[event(zero, work), event(work, head)]]), /creation outside/);
  assert.throws(() => check([events], 'd'.repeat(40)), /does not include/);
  const { repo, ids: [old, base, tip] } = graph(t, [[], [1], [1]]);
  assert.throws(() => pushAccounts([[event(zero, old), event(old, tip)]], ref, base, tip, repo), /does not include/);
});

test('rejects missing activity, wrong scope, non-forward movement, recreation and untrusted actors', t => {
  const { check, old, work, base, head, events: [create, first, last] } = updated(t);
  for (const page of [
    [create, last], [create, first], [first, last], [create, first, { ...last, ref: ref + '-other' }],
    [create, first, { ...last, actor: null }], [create, first, { ...last, actor: { type: 'Bot', id: 2 } }],
    [create, first, event(work, base), event(base, head)],
    [create, first, event(work, old), event(old, head)], [create, first, event(work, work), last],
    ...['force_push', 'branch_creation', 'branch_deletion', 'unexpected'].map(activity_type =>
      [create, first, { ...last, activity_type }]),
  ]) assert.throws(() => check([page]));
});

test('complete pages retain every sender, missing or truncated pages stop', t => {
  const { repo, ids } = graph(t, Array.from({ length: 101 }, (_, i) => i ? [i] : []));
  const rows = ids.map((sha, i) => event(ids[i - 1] ?? zero, sha, i === 50 ? 2 : 1));
  const check = pages => pushAccounts(pages, ref, ids[0], ids.at(-1), repo);
  assert.deepEqual(check([rows.slice(0, 100), rows.slice(100)]), [1, 2]);
  for (const broken of [[rows.slice(0, 100)], [rows.slice(100)], [rows.slice(0, 99), rows.slice(100)],
    [rows.slice(0, 100), [], rows.slice(100)]]) assert.throws(() => check(broken));
});

test('shallow, missing and grafted history stop even for otherwise valid activity', t => {
  const { repo, old, events, check, base, head } = updated(t);
  assert.throws(() => pushAccounts([events], ref, base, head, join(repo, 'absent')));
  writeFileSync(join(repo, '.git', 'shallow'), old + '\n');
  assert.throws(() => check([events]), /shallow/);
  writeFileSync(join(repo, '.git', 'info', 'grafts'), head + ' ' + old + '\n');
  assert.throws(() => check([events]), /overrides/);
});

const user = (id, login = 'user-' + id) => ({ id, login, type: 'User' });
const web = user(19864447, 'web-flow');
const verified = { verification: { verified: true, reason: 'valid' } };

function mapped(t, paths) {
  const { work, base, head, repo, events } = updated(t, paths);
  const repository = 'test/pilot', repoInfo = { full_name: repository };
  // The work commit comes from a different branch. Neither mapped
  // account ever pushes this ref. The other parent is the updated base.
  execFileSync('git', ['-C', repo, 'branch', 'other', work]);
  const rows = [
    { sha: head, author: user(2), committer: user(2), parents: [{ sha: work }, { sha: base }], commit: verified },
    { sha: work, author: user(3, 'Approver'), committer: user(4, 'Integrator'), commit: verified },
  ];
  const pr = { number: 13, state: 'open', user: user(5), commits: 2,
    base: { sha: base, ref: 'main', repo: repoInfo }, head: { sha: head, ref: 'pilot/test', repo: repoInfo } };
  function run(pages = [rows]) {
    return collect([repository, '13', base, head, repo], (...args) => {
      if (args[0] === 'repos/test/pilot/pulls/13') return pr;
      if (args[0].startsWith('user/')) return user(Number(args[0].slice(5)));
      assert.deepEqual(args.slice(0, 4), ['--paginate', '--slurp', '-X', 'GET']);
      if (args[4] === 'repos/test/pilot/activity') return [events];
      assert.equal(args[4], 'repos/test/pilot/pulls/13/commits');
      return pages;
    });
  }
  const dir = mkdtempSync(join(tmpdir(), 'g1-evidence-'));
  t.after(() => rmSync(dir, { recursive: true }));
  function actors() {
    const evidence = run();
    const ci = join(import.meta.dirname, '../../templates/g1/ci');
    writeActors(dir, ci, evidence, repository, '13', base, head, pr.user.login, repo);
    assert.deepEqual(JSON.parse(readFileSync(join(dir, 'actors.json'))).pushers, ['user-1', 'user-2']);
    // The packaged bridge and the template must produce identical exclusions.
    const original = execFileSync(process.execPath, [join(ci, 'make-github-actors.mjs'),
      join(dir, 'actors.json'), repository, '13', base, head, pr.user.login, 'user-1', repo], { encoding: 'utf8' });
    assert.equal(original, readFileSync(join(dir, 'actors.txt'), 'utf8'));
    return readFileSync(join(dir, 'actors.txt'), 'utf8').trim().split(/\r?\n/);
  }
  return { run, rows, pr, actors };
}

test('actor union includes imported author, distinct committer, PR author and every pusher', t => {
  assert.deepEqual(mapped(t).actors(), [
    'github:approver', 'github:integrator', 'github:user-1', 'github:user-2', 'github:user-5',
  ]);
});

for (const role of ['author', 'committer']) {
  test('unmapped, bot or inconsistent ' + role + ' stops collection', t => {
    const { run, rows } = mapped(t);
    for (const invalid of [null, undefined, { ...user(6), type: 'Bot' }, user(1, 'other'), user(8, 'user-1')]) {
      rows[1][role] = invalid;
      assert.throws(() => run(), /account/);
    }
  });
}

test('only verified two-parent web-flow committer is allowed, both accounts are excluded', t => {
  const { rows, actors, run } = mapped(t);
  rows[0].author = user(7, 'MergeAuthor');
  rows[0].committer = web;
  const names = actors();
  assert(names.includes('github:mergeauthor'));
  assert(names.includes('github:web-flow'));
  rows[0].author = web;
  assert.throws(() => run(), /web-flow/);
  rows[0].author = user(2);
  for (const account of [user(6, 'web-flow'), user(web.id, 'impostor'), { ...web, type: 'Bot' }]) {
    rows[0].committer = account;
    assert.throws(() => run(), /web-flow|non-user/);
  }
  rows[0].committer = web;
  rows[0].commit = { verification: { verified: false } };
  assert.throws(() => run(), /web-flow/);
  rows[0].commit = verified;
  rows[0].parents.reverse();
  assert.throws(() => run(), /web-flow/);
  rows[0].parents.reverse();
  rows[1].committer = web;
  rows[1].parents = rows[0].parents;
  assert.throws(() => run(), /web-flow/);
});

test('missing, extra, substituted, repeated or truncated commits stop collection', t => {
  const { run, rows, pr } = mapped(t);
  const foreign = { ...rows[1], sha: 'd'.repeat(40) };
  for (const pages of [[], [[rows[0]]], [[...rows, foreign]], [[rows[0], foreign]],
    [[rows[0], rows[0]]], [[rows[0]], [rows[1]]], [[rows[0], null]]]) {
    assert.throws(() => run(pages), /commit/);
  }
  for (const count of [undefined, 1, 3, 251]) {
    pr.commits = count;
    assert.throws(() => run(), /count/);
  }
});

test('all PR commit pages must be present even when the first page contains the tip', t => {
  const { repo, ids } = graph(t, Array.from({ length: 102 }, (_, i) => i ? [i] : []));
  const base = ids[0], head = ids.at(-1), repository = 'test/pilot', info = { full_name: repository };
  const rows = ids.slice(1).reverse().map(sha => ({ sha, author: user(1), committer: user(1) }));
  const run = pages => collect([repository, '13', base, head, repo], (...args) => {
    if (args[0] === 'user/1') return user(1);
    if (args[4]?.endsWith('/activity')) return [[event(zero, base), event(base, head)]];
    if (args[4]?.endsWith('/commits')) return pages;
    return { commits: rows.length, number: 13, user: user(1), state: 'open',
      base: { sha: base, ref: 'main', repo: info }, head: { sha: head, ref: 'pilot/test', repo: info } };
  });
  const first = rows.slice(0, 100);
  assert.throws(() => run([first]), /incomplete/);
  assert.equal(run([first, rows.slice(100)]).attributions.length, 101);
});

test('retarget and close refuse collection, reopening rechecks the original union', t => {
  const {pr, actors} = mapped(t);
  const original = actors();
  pr.base.ref = 'other';
  assert.throws(actors, /unexpected PR/);
  pr.base.ref = 'main';
  pr.state = 'closed';
  assert.throws(actors, /unexpected PR/);
  pr.state = 'open';
  assert.deepEqual(actors(), original);
});

for (const mixed of [false,true]) {
  test((mixed ? 'mixed' : 'approval-only') + ' commit retains mapped author and committer despite local email', t => {
    const paths = ['.ai/changes/test/approvals/g-analysis-approver.json'];
    if (mixed) paths.push('src/change.go');
    const {actors} = mapped(t, paths);
    assert.deepEqual(actors(), ['github:approver','github:integrator','github:user-1','github:user-2','github:user-5']);
  });
}
