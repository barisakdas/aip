import assert from 'node:assert/strict';
import test from 'node:test';
import { verifyRuleset } from './github-ruleset.mjs';

const expected = { repository: 'example/g1-pilot', rulesetId: 20, appId: 40, context: 'AIP G1' };

function evidence() {
  const rules = [
    { type: 'deletion' },
    { type: 'non_fast_forward' },
    { type: 'pull_request', parameters: { allowed_merge_methods: ['merge'] } },
    { type: 'required_status_checks', parameters: {
      strict_required_status_checks_policy: true,
      do_not_enforce_on_create: false,
      required_status_checks: [{ context: expected.context, integration_id: expected.appId }],
    } },
  ];
  const ruleset = {
    id: expected.rulesetId, source: expected.repository, source_type: 'Repository',
    target: 'branch', enforcement: 'active', bypass_actors: [],
    conditions: { ref_name: { include: ['refs/heads/main'], exclude: [] } },
    rules,
  };
  const branch = structuredClone(rules).map(rule => ({
    ...rule, ruleset_id: expected.rulesetId, ruleset_source: expected.repository,
    ruleset_source_type: 'Repository',
  }));
  return { ruleset, branch };
}

test('verifies the configured App in both repository and effective branch readbacks', () => {
  const { ruleset, branch } = evidence();
  assert.deepEqual(verifyRuleset(expected, ruleset, branch), []);
});

test('a matching name with missing or incorrect App binding fails closed in either readback', () => {
  const { ruleset, branch } = evidence();
  delete ruleset.rules[3].parameters.required_status_checks[0].integration_id;
  branch[3].parameters.required_status_checks[0].integration_id = 41;
  assert.deepEqual(verifyRuleset(expected, ruleset, branch), ['RULESET_CHECK_SOURCE', 'MAIN_CHECK_SOURCE']);
});

test('the rule must be effective for the expected repository and require a current branch', () => {
  const { ruleset, branch } = evidence();
  const wrongRepository = branch.map(rule => ({ ...rule, ruleset_source: 'example/other' }));
  assert.deepEqual(verifyRuleset(expected, ruleset, wrongRepository), ['MAIN_PROTECTION_MISSING']);
  branch[3].parameters.strict_required_status_checks_policy = false;
  assert.deepEqual(verifyRuleset(expected, ruleset, branch), ['MAIN_FRESHNESS_POLICY']);
});

test('ref scope, active mode and no bypass must be explicit', () => {
  const { ruleset, branch } = evidence();
  ruleset.enforcement = 'evaluate';
  ruleset.conditions.ref_name.exclude = ['refs/heads/main'];
  delete ruleset.bypass_actors;
  assert.deepEqual(verifyRuleset(expected, ruleset, branch), [
    'RULESET_SCOPE_OR_ENFORCEMENT', 'RULESET_BYPASS_NOT_EMPTY',
  ]);
});

test('a missing PR protection in either readback fails closed', () => {
  const { ruleset, branch } = evidence();
  ruleset.rules = ruleset.rules.filter(rule => rule.type !== 'pull_request');
  assert.deepEqual(verifyRuleset(expected, ruleset, branch), ['RULESET_PROTECTION_MISSING']);
  const expectedRuleset = evidence().ruleset;
  const missingForcePushProtection = branch.filter(rule => rule.type !== 'non_fast_forward');
  assert.deepEqual(verifyRuleset(expected, expectedRuleset, missingForcePushProtection), ['MAIN_PROTECTION_MISSING']);
});
