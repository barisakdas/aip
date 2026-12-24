import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const oid = value => typeof value === 'string' && /^[0-9a-f]{40}$/.test(value);
const login = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/;
const branch = /^pilot\/[a-z0-9][a-z0-9-]{0,40}$/;
const zero = '0'.repeat(40);
const pageSize = 100;
// https://api.github.com/users/web-flow (2026-12-16, type User).
const webFlowId = 19864447;

function requireValid(condition, message) {
  if (!condition) throw new Error(message);
}

// Walk the complete local commit graph once. No lazy fetch, replace refs or grafts.
// A missing parent, Git failure or output beyond the pilot budget stops collection.
function localGit(checkout, ...args) {
  return execFileSync('git', ['-C', checkout, '--no-replace-objects',
    '--no-lazy-fetch', '-c', 'core.commitGraph=false', ...args], {
    encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 10000, maxBuffer: 8 * 1024 * 1024,
  }).trim();
}

function ancestry(checkout, head) {
  const git = (...args) => localGit(checkout, ...args);
  requireValid(!process.env.GIT_GRAFT_FILE && !process.env.GIT_SHALLOW_FILE &&
    !existsSync(resolve(checkout, git('rev-parse', '--git-path', 'info/grafts'))), 'history overrides');
  requireValid(git('rev-parse', '--is-shallow-repository') === 'false', 'shallow history');
  requireValid(git('rev-parse', 'HEAD') === head, 'wrong checkout');
  const graph = new Map();
  for (const line of git('rev-list', '--parents', head).split('\n')) {
    const [commit, ...parents] = line.trim().split(' ');
    requireValid(oid(commit) && parents.every(oid), 'invalid commit graph');
    graph.set(commit, parents);
  }
  for (const parents of graph.values()) {
    requireValid(parents.every(parent => graph.has(parent)), 'incomplete ancestry');
  }
  return (before, after) => {
    if (!graph.has(before) || !graph.has(after)) return false;
    const pending = [after], visited = new Set();
    while (pending.length) {
      const id = pending.pop();
      if (id === before) return true;
      if (visited.has(id)) continue;
      visited.add(id);
      pending.push(...graph.get(id));
    }
    return false;
  };
}

export function pushAccounts(pages, ref, base, head, checkout) {
  requireValid(oid(base) && oid(head) && base !== head && typeof ref === 'string' &&
    /^refs\/heads\/pilot\/[a-z0-9][a-z0-9-]{0,40}$/.test(ref), 'invalid subject');
  requireValid(Array.isArray(pages) && pages.length > 0 && pages.length <= 3 &&
    pages.every((page, i) => Array.isArray(page) && page.length > 0 && page.length <= pageSize &&
      (i === pages.length - 1 || page.length === pageSize)), 'incomplete activity pages');
  const activity = pages.flat();
  requireValid(activity.length >= 2 && activity.length <= 250, 'activity outside pilot limits');
  const ancestor = ancestry(checkout, head);
  requireValid(ancestor(base, head), 'reviewed head does not include current base');
  let current = zero;
  const ids = new Set();
  for (const [i, entry] of activity.entries()) {
    requireValid(entry?.ref === ref && entry.before === current && oid(entry.after) &&
      entry.actor?.type === 'User' && Number.isSafeInteger(entry.actor.id) && entry.actor.id > 0,
    'unverified actor or interrupted push chain');
    if (i === 0) {
      requireValid(entry.activity_type === 'branch_creation' && ancestor(entry.after, base),
        'creation outside protected history');
    } else {
      requireValid(entry.activity_type === 'push' && entry.after !== current && ancestor(current, entry.after),
        'expected forward push on original branch');
    }
    ids.add(entry.actor.id);
    current = entry.after;
  }
  requireValid(current === head, 'activity does not cover head');
  return [...ids].sort((a, b) => a - b);
}

function gh(...args) {
  return JSON.parse(execFileSync('gh', ['api', ...args], {
    encoding: 'utf8', timeout: 20000, maxBuffer: 8 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'],
  }));
}

// Account links are exclusion hints, never proof of a push or authority to approve.
function accounts() {
  const byId = new Map(), byName = new Map();
  return (account, webMerge = false) => {
    requireValid(account?.type === 'User' && Number.isSafeInteger(account.id) && account.id > 0 &&
      typeof account.login === 'string' && login.test(account.login), 'unmapped or non-user account');
    const id = account.id, name = account.login.toLowerCase();
    if (id === webFlowId || name === 'web-flow') {
      requireValid(webMerge && id === webFlowId && name === 'web-flow', 'unexpected web-flow identity');
    }
    requireValid((!byId.has(id) || byId.get(id) === name) && (!byName.has(name) || byName.get(name) === id),
      'ambiguous account binding');
    byId.set(id, name);
    byName.set(name, id);
    return { id, login: name, type: 'User' };
  };
}

function commitAccounts(read, endpoint, count, base, head, checkout, account) {
  // GitHub caps this endpoint at 250. Never accept the visible prefix of a longer range.
  requireValid(Number.isSafeInteger(count) && count > 0 && count <= 250, 'unsupported PR commit count');
  const local = new Set(localGit(checkout, 'rev-list', base + '..' + head).split(/\r?\n/));
  requireValid(local.size === count && local.has(head), 'PR and local commit counts differ');
  const pages = read('--paginate', '--slurp', '-X', 'GET', endpoint + '/commits', '-f', 'per_page=' + pageSize);
  requireValid(Array.isArray(pages) && pages.length === Math.ceil(count / pageSize) &&
    pages.every((page, i) => Array.isArray(page) && page.length === Math.min(pageSize, count - i * pageSize)),
  'incomplete PR commit pages');
  const rows = pages.flat().map(row => {
    requireValid(oid(row?.sha) && local.delete(row.sha), 'foreign or duplicate PR commit');
    const author = account(row.author);
    const verification = row.commit?.verification;
    let webMerge = false;
    if (row.committer?.id === webFlowId) {
      const parents = localGit(checkout, 'show', '-s', '--format=%P', row.sha).split(' ');
      webMerge = verification?.verified === true && verification.reason === 'valid' &&
        parents.length === 2 && Array.isArray(row.parents) && row.parents.length === 2 &&
        parents.every((sha, i) => row.parents[i]?.sha === sha);
    }
    return { sha: row.sha, author, committer: account(row.committer, webMerge), webMerge };
  });
  requireValid(local.size === 0, 'missing PR commit');
  return rows;
}

export function collect(args, read = gh) {
  const [repository, number, base, head, checkout] = args;
  requireValid(args.length === 5 && /^[-A-Za-z0-9]+\/[A-Za-z0-9_.-]+$/.test(repository) &&
    /^[1-9][0-9]*$/.test(number) && oid(base) && oid(head) && checkout, 'invalid collector arguments');
  const endpoint = `repos/${repository}/pulls/${number}`;
  const pr = read(endpoint);
  requireValid(pr.number === Number(number) && pr.state === 'open' && pr.base?.ref === 'main' &&
    pr.base.repo?.full_name === repository && pr.head?.repo?.full_name === repository &&
    oid(pr.base.sha) && pr.head.sha === head && branch.test(pr.head.ref), 'unexpected PR');
  if (pr.base.sha !== base) {
    requireValid(ancestry(checkout, head)(pr.base.sha, base), 'reported PR base outside main history');
  }
  const ref = 'refs/heads/' + pr.head.ref;
  const pages = read('--paginate', '--slurp', '-X', 'GET', `repos/${repository}/activity`,
    '-f', 'ref=' + ref, '-f', 'direction=asc', '-f', 'per_page=' + pageSize);
  const account = accounts();
  const owner = account(pr.user).login;
  const pushers = pushAccounts(pages, ref, base, head, checkout).map(id => {
    const user = account(read('user/' + id));
    requireValid(user.id === id, 'unresolved push identity');
    return user.login;
  }).sort();
  requireValid(new Set(pushers).size === pushers.length, 'ambiguous push identity');
  const attributions = commitAccounts(read, endpoint, pr.commits, base, head, checkout, account);
  return { schemaVersion: 'g1-github-actor-evidence-2', repository, pullRequest: number,
    base, head, complete: true, owner, pushers, attributions };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    console.log(JSON.stringify(collect(process.argv.slice(2))));
  } catch {
    console.error('pilot collector: GitHub history or identity did not verify');
    process.exitCode = 1;
  }
}
