import { buildActors, exactFields, requireEvidence } from './make-platform-actors.mjs';

try {
  const args = process.argv.slice(2);
  const [file, repository, pullRequest, base, head, owner, sender, checkout] = args;
  requireEvidence(args.length === 8 && /^[A-Za-z0-9-]+\/[A-Za-z0-9_.-]+$/.test(repository));
  const login = value => {
    requireEvidence(typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/.test(value));
    return value.toLowerCase();
  };
  const names = new Map(), ids = new Map();
  function account(user, webMerge) {
    exactFields(user, 'id login type');
    const name = login(user.login);
    requireEvidence(user.type === 'User' && Number.isSafeInteger(user.id) && user.id > 0 &&
      (!names.has(user.id) || names.get(user.id) === name) && (!ids.has(name) || ids.get(name) === user.id));
    // https://api.github.com/users/web-flow — even the service account adds an exclusion.
    requireEvidence((user.id === 19864447) === webMerge && (name === 'web-flow') === webMerge);
    names.set(user.id, name);
    ids.set(name, user.id);
    return name;
  }
  const human = value => {
    const name = login(value);
    requireEvidence(name !== 'web-flow');
    return name;
  };
  process.stdout.write(buildActors('github', [file, repository, pullRequest, base, head, checkout], human,
    (row, git) => {
      exactFields(row, 'author committer sha webMerge');
      requireEvidence(typeof row.webMerge === 'boolean');
      if (row.webMerge) requireEvidence(git('show', '-s', '--format=%P', row.sha).split(' ').length === 2);
      return [account(row.author, false), account(row.committer, row.webMerge)];
    }, owner, sender === '--no-event' ? '' : sender));
} catch {
  console.error('make-github-actors: expected complete GitHub actor evidence v2 for this PR and checkout.');
  process.exitCode = 1;
}
