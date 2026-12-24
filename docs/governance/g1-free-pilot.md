# G1 GitHub Free pilot results

## Validity of a successful check

An existing green App check does not automatically expire when an approval
expires or when a parent policy or the verifier changes outside the repository.
The strict base rule covers movement of the target branch. It does not check
those inputs. The operator's readiness check only compares observations at
the time it runs. An earlier bundle can still contain superseded pins.
If authority or inputs have changed, stop and require a fresh evaluation
under current authority. The pilot cannot force that step at merge time.
This is an open limitation of the experimental draft and a **P0 requirement
for production**. A merge with expired approval on an unchanged base remains
untested.

## Commit attribution

The local F-8 change adds the GitHub-linked author and committer of every
commit to the PR author and all authenticated pushers. The collector requires
an exact match between the paginated PR commits and local `base..head`.
It stops on duplicates, missing or extra commits and PRs beyond the
[250-commit API limit](https://docs.github.com/en/rest/pulls/pulls#list-commits-on-a-pull-request).
Unmapped accounts and bots stop collection.

The [web-flow account](https://api.github.com/users/web-flow) with
numeric ID `19864447` and type `User` is allowed only as a merge committer.
Both accounts are included in the v2 exclusion set. The
pilot requires a GitHub verification result of `verified=true` and
`reason=valid` with both merge parents matching local Git in order. The
collector stops on a web-flow author. These conditions
describe the pilot filter and do not independently prove which UI was used.

Only the push identifies the authenticated sender. A sender can rewrite
author and committer fields. `Co-authored-by` trailers do not count.
Attribution only adds exclusions. It can catch accidental self-approval
and can also be falsely attributed. It cannot establish human authorship
or prevent collusion. The new path has local synthetic coverage only.
The historical GitHub decisions below predate this change.

## Original pilot observations

G1 is a Proposed protocol candidate. This pilot exercised a dedicated GitHub App in a public test repository with synthetic changes, checks and signatures. The verifier ran locally from source commit `6cd64e2bdd4276707c45d2d26fc5b8b01411eff4`. GitHub enforced the App's result on `main` through active ruleset `29272841`. [Pilot repository](https://github.com/barisakdas/aip-g1-free-pilot-20261211), [ruleset](https://api.github.com/repos/barisakdas/aip-g1-free-pilot-20261211/rulesets/29272841)

| Case | Observed GitHub decision |
| --- | --- |
| [Valid change](https://github.com/barisakdas/aip-g1-free-pilot-20261211/pull/1) | Merged with HTTP 200. [Merge commit](https://github.com/barisakdas/aip-g1-free-pilot-20261211/commit/0419a8151893bb63e900d8fe6f83d30c4beaaf13) |
| [Missing approval](https://github.com/barisakdas/aip-g1-free-pilot-20261211/pull/2), [failed required check](https://github.com/barisakdas/aip-g1-free-pilot-20261211/pull/3), [approval for an earlier subject](https://github.com/barisakdas/aip-g1-free-pilot-20261211/pull/4) | Each merge returned HTTP 405 with the required check failing. |
| [New revision after a passing check](https://github.com/barisakdas/aip-g1-free-pilot-20261211/pull/5) | The new head needed its own check. Merge returned HTTP 405. |
| Ordinary direct push of the approved head | GitHub rejected the update under its repository rules. The response required a merge commit under the configured merge methods. |

GitHub kept `main` at the original commit through every rejection. The owner removed the App installation after the experiment. GitHub still serves the historical PR decisions and check runs, and the rule still names App `6166318`. The removed installation can no longer publish checks to the pilot repository.

**2026-12-16** — The [14 December evidence](../../scripts/release/snapshot-scope.md#scope-22) says the App was left installed, which conflicts with the earlier removal report, and the current installation status is unknown.

The experiment covered same-repository branches and authenticated push identities. It used synthetic approver keys. The repository owner could edit the rule. GitHub's handling of a same-named check from another publisher, human authority and revocation, and a governed policy update followed by an ordinary PR remain outside the observed results. The protected workflow template and the GitLab and Azure DevOps templates have separate qualification work. [Enforcement guide](g1-enforcement.md), [G1 specification](../../protocol/governance/g1/README.md)
