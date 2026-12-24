import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const protectedRules = ['deletion', 'non_fast_forward', 'pull_request', 'required_status_checks'];
const positiveId = value => Number.isSafeInteger(value) && value > 0;
const emptyArray = value => Array.isArray(value) && value.length === 0;
const only = (values, value) => Array.isArray(values) && values.length === 1 && values[0] === value;

// This checks the two GitHub REST readbacks for the dedicated App profile on main.
// The expected repository, ruleset, context and App identity come from the operator's configuration.
export function verifyRuleset(expected, ruleset, branchRules) {
  const { repository, rulesetId, appId, context } = expected;
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository) ||
      !positiveId(rulesetId) || !positiveId(appId) || typeof context !== 'string' || !context.trim()) {
    return ['INVALID_EXPECTED_CONFIGURATION'];
  }
  const findings = [];
  if (ruleset?.id !== rulesetId || ruleset.source !== repository || ruleset.source_type !== 'Repository' ||
      ruleset.target !== 'branch' || ruleset.enforcement !== 'active' ||
      !only(ruleset.conditions?.ref_name?.include, 'refs/heads/main') ||
      !emptyArray(ruleset.conditions?.ref_name?.exclude)) {
    findings.push('RULESET_SCOPE_OR_ENFORCEMENT');
  }
  if (!emptyArray(ruleset?.bypass_actors)) findings.push('RULESET_BYPASS_NOT_EMPTY');

  const effective = Array.isArray(branchRules) ? branchRules.filter(rule =>
    rule?.ruleset_id === rulesetId && rule.ruleset_source === repository &&
    rule.ruleset_source_type === 'Repository') : [];
  for (const [label, rules] of [['RULESET', ruleset?.rules], ['MAIN', effective]]) {
    const expectedTypes = Array.isArray(rules) && protectedRules.every(type =>
      rules.filter(rule => rule?.type === type).length === 1);
    if (!expectedTypes) {
      findings.push(label + '_PROTECTION_MISSING');
      continue;
    }
    const pullRequest = rules.find(rule => rule?.type === 'pull_request').parameters;
    if (!only(pullRequest?.allowed_merge_methods, 'merge')) findings.push(label + '_MERGE_METHODS');
    const status = rules.find(rule => rule?.type === 'required_status_checks').parameters;
    if (status?.strict_required_status_checks_policy !== true || status.do_not_enforce_on_create !== false) {
      findings.push(label + '_FRESHNESS_POLICY');
    }
    const checks = status?.required_status_checks;
    if (!Array.isArray(checks) || checks.length !== 1 ||
        checks[0]?.context !== context || checks[0]?.integration_id !== appId) {
      findings.push(label + '_CHECK_SOURCE');
    }
  }
  return findings;
}

function main(args) {
  const [repository, ruleset, app, context, rulesetPath, branchRulesPath] = args;
  if (args.length !== 6 || !/^[1-9][0-9]*$/.test(ruleset) || !/^[1-9][0-9]*$/.test(app)) {
    console.error('usage: github-ruleset.mjs REPOSITORY RULESET_ID APP_ID CHECK_CONTEXT RULESET_JSON MAIN_RULES_JSON');
    return 2;
  }
  const expected = { repository, rulesetId: Number(ruleset), appId: Number(app), context };
  let findings;
  try {
    const read = path => JSON.parse(readFileSync(path, 'utf8').replace(/^\uFEFF/, ''));
    findings = verifyRuleset(expected, read(rulesetPath), read(branchRulesPath));
  } catch {
    console.error('Could not read the GitHub ruleset evidence as JSON.');
    return 2;
  }
  console.log(JSON.stringify({ ...expected, branch: 'main', result: findings.length ? 'blocked' : 'verified', findings }));
  return findings.length ? 4 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = main(process.argv.slice(2));
}
