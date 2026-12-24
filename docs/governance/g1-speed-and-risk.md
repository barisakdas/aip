# G1: staying fast without skipping stages

Status: candidate guidance for the Proposed G1 slice, not an Accepted AIP contract. Written for engineering managers.

## The idea in one paragraph

Every change goes through every stage: analysis, design, develop, review, QA, security. Nothing is skipped to save time or tokens. What changes with risk is **who operates each gate**: a machine for low-risk work, a human for higher risk. Speed comes from removing waiting, not from removing steps.

## Every stage always runs

A stage produces a deliverable (analysis, design, change summary, review findings, test results, threat review). The deliverable is always written, recorded and digested, whether a person or an AI agent wrote it. A missing stage fails the gate (`STG-MISSING`), and agents are told never to skip one. A short deliverable for a small change is fine; no deliverable is not.

## Risk decides who operates the gate

Each stage has a gate. The policy sets, per risk tier, whether the gate is:

- **auto**: the machine passes it when the stage is complete, its required checks passed and no questions are open;
- **human**: named people with the right role must sign off, and high risk needs two.

In the reference policy, analysis and design are auto at low risk and human above; review is always human; develop, QA and security are auto at low and medium risk when the checks pass, and human at high.

## Risk is computed, not declared

The gate looks at the files the change touches and applies the company's path rules (for example authentication, payments, migrations, infrastructure and CI are high; docs are low). The change takes the highest tier of any file it touches. Files nobody classified count as medium by default.

A person or agent may declare a risk, but a declaration can only raise the tier. Lowering it needs an explicit override signed by a risk authority, and is refused for files covered by a stricter rule or for protected paths. Changes to the policy itself or the CI workflows are always high.

## Questions: blocking or assumption

Agents and people record every open point in the decision log:

- A **blocking question** stops the work that depends on it until a human answers. Use it when a wrong guess is costly or hard to undo. An unanswered one blocks the merge. The answer is written into the decision log (by whoever records it, so it is a record, not proof), and the question makes its stage's gate human: the answer becomes binding when a human approves that gate.
- An **assumption** lets work continue. It is shown to the final approver, who accepts or rejects it. Use it when a sensible default exists and a wrong guess is cheap to fix.

This keeps people from being interrupted for small things while making sure no guess is silent.

## A low-risk change still gets a human at the end

The final gate is always human, in every tier. A docs-only change may pass the earlier gates by machine, but one person still approves the whole result. Three safeguards make that approval meaningful:

1. **Risk is computed, not declared.** The approver can trust the tier because the author could not lower it.
2. **All assumptions are shown at final approval.** Nothing the agent guessed stays hidden inside a stage.
3. **Post-merge sampling and audit is a company practice.** Periodically pick merged low-risk changes and re-check them: were the assumptions right, did the checks mean anything, was the tier correct? G1 does not run this for you. It is a habit you add, and it is how you tune the risk rules over time.

## Returns and rework

A return is normal, not a failure. When a review, QA or security finds a problem, the stage that must be reworked is returned with a reason, and only the affected stages run again; approvals given for them become stale and are signed again, everything upstream stays valid. Nobody fixes another persona's deliverable silently, so the record shows who found what and who reworked it. Repeated returns are a signal: after the policy's `maxReturns` the gate escalates to a human gate instead of looping.

## What one change costs

Measured on the walkthrough change (medium risk, happy path) with the `aip change` commands: 18 commands (1 `init`, 6 `claim`, 6 `submit`, 4 `approve`, 1 `check`). People and agents write six deliverables by hand; nothing else is hand-edited. Before the `change` commands the same change took 33 commands and about 46 hand edits (request files, event requests, appended YAML, digests, signed approvals saved from stdout). A high-risk change with two approvers still needs 14 signatures.

## What this does not do

- It does not make agents trustworthy. Adapters and persona briefs ask agents to cooperate; only the merge gate enforces anything.
- A local pass is early feedback, not authority. Only the CI gate run counts.
- A signature proves a key was used, not who typed. Key custody is the company's decision.

## Tuning for speed

- Keep risk rules accurate so low-risk work really is classified low.
- Keep checks fast and reliable; a flaky check slows everyone.
- Give each gate more than one possible approver so nothing waits on one person.
- High risk needs two approvals on every gate (all seven, final gate included), and one person's approval counts once. Register enough approvers per role (at least two for each role, preferably more) or a high-risk change cannot merge; with only two approvers holding every role, both must sign all 14 approvals. That is a cost of the high tier, not a defect.
- Review the assumptions in your post-merge sampling; frequent wrong assumptions mean the standards or briefs need work.
