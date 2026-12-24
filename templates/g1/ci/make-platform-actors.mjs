import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

// Only consume protected collector output. JSON cannot authenticate its own source.
export function requireEvidence(ok) {
  if (!ok) throw new Error('incomplete or inconsistent actor evidence');
}

export function exactFields(value, fields) {
  const expected = fields.split(' ');
  requireEvidence(value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === expected.length && expected.every(key => Object.hasOwn(value, key)));
}

export function buildActors(platform, args, normalize, attribution, expectedOwner, sender) {
  const [file, repository, pullRequest, base, head, checkout] = args;
  requireEvidence(args.length === 6 && checkout && repository && /^[1-9][0-9]*$/.test(pullRequest) &&
    /^[a-f0-9]{40}$/.test(base) && /^[a-f0-9]{40}$/.test(head) && head !== base);
  const evidence = JSON.parse(readFileSync(file, 'utf8'));
  exactFields(evidence, 'attributions base complete head owner pullRequest pushers repository schemaVersion');
  requireEvidence(evidence.schemaVersion === 'g1-' + platform + '-actor-evidence-2' &&
    evidence.complete === true && evidence.repository === repository && evidence.pullRequest === pullRequest &&
    evidence.base === base && evidence.head === head && Array.isArray(evidence.pushers) &&
    evidence.pushers.length > 0 && Array.isArray(evidence.attributions));
  const owner = normalize(evidence.owner);
  const actors = new Set(evidence.pushers.map(normalize));
  if (expectedOwner !== undefined) requireEvidence(owner === normalize(expectedOwner));
  // Check the event sender against actual pushers before adding anyone else.
  if (sender !== undefined && sender !== '') requireEvidence(actors.has(normalize(sender)));
  actors.add(owner);

  const git = (...params) => execFileSync('git', ['-C', checkout, '--no-replace-objects',
    '-c', 'core.commitGraph=false', ...params], { encoding: 'utf8', timeout: 10000,
    env: { ...process.env, GIT_NO_LAZY_FETCH: '1' }, stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  requireEvidence(!process.env.GIT_GRAFT_FILE && !process.env.GIT_SHALLOW_FILE &&
    !existsSync(resolve(checkout, git('rev-parse', '--git-path', 'info/grafts'))) &&
    git('rev-parse', '--is-shallow-repository') === 'false' && git('rev-parse', 'HEAD') === head);
  const commits = new Set(git('rev-list', base + '..' + head).split(/\r?\n/));
  requireEvidence(commits.has(head) && commits.size <= 2000 && commits.size === evidence.attributions.length);
  for (const row of evidence.attributions) {
    requireEvidence(commits.delete(row?.sha));
    for (const identity of attribution(row, git)) actors.add(identity);
  }
  requireEvidence(commits.size === 0 && actors.size <= 256);
  return [...actors].sort().map(name => platform + ':' + name + '\n').join('');
}

// Experimental non-GitHub profiles supply normalized platform IDs without a prefix.
if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [platform, ...args] = process.argv.slice(2);
    requireEvidence(['gitlab', 'azdo'].includes(platform));
    const normalize = name => {
      requireEvidence(typeof name === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:@/-]*$/.test(name) &&
        name.length + platform.length + 1 <= 128);
      return name;
    };
    process.stdout.write(buildActors(platform, args, normalize, row => {
      exactFields(row, 'author committer sha');
      return [normalize(row.author), normalize(row.committer)];
    }));
  } catch {
    console.error('Protected platform identity evidence required.');
    process.exitCode = 1;
  }
}
