# G1 enforcement: what the CI job does and what you must configure

Status: candidate documentation for the [G1 governed change gate](../../protocol/governance/g1/README.md). The bundled CI templates remain unqualified on their hosting services. A separate GitHub Free App pilot exercised live merge decisions with synthetic fixtures. [Pilot results and bounds](g1-free-pilot.md)

## 1. The one rule

**A local run of `aip` is feedback. Only a protected, required status check is enforcement.**

`aip gate check` reads files and prints a verdict. It cannot stop a merge, and anyone can skip it, edit it or run it with other inputs. The verdict means something only when it is produced by a trusted CI job, from a policy taken from the protected target branch, and when the hosting service refuses to merge without that job's success. The CLI says so itself: `coverage: g1-candidate`, `inputs: supplied`.

## 2. How the protected workflow template works

This section describes the organization workflow profile. The GitHub Free experiment used a dedicated App as the check publisher and has a separate runbook and evidence. [GitHub Free pilot](g1-free-pilot.md)

```
pull request ──> trusted CI job (definition from the protected base branch)
                  ├─ checkout base branch  -> trusted/   (policy, helper scripts)
                  ├─ checkout PR head      -> head/      (DATA only, never executed)
                  ├─ make-subject   -> subject.json   (base, head, headTree, contentTree, dirty, changedPaths, commits)
                  ├─ make-checks    -> checks.json    (job conclusions only)
                  ├─ request.json   (paths, now, policyPath)
                  └─ aip gate check request.json  -> exit 0 pass | exit 4 blocked
required gate (workflow pinned to the base branch, section 3)  ──>  merge button
```

The PR's own code runs only in a separate checks workflow (`aip-checks.yml`, `pull_request`, no secrets). The gate job never executes anything from the PR; it reads that workflow's job conclusions through the platform API for the exact head SHA and the exact workflow file path.

- **Policy.** G1 uses the policy from `trusted/` (the protected target branch) for evaluation. When the PR changes the policy, G1 reads the proposed policy bytes to check the adapters' digest.
- **Subject** is computed by `make-subject.sh` / `make-subject.ps1` from git, not from anything the change claims. `changedPaths` uses `--no-renames`, so a file moved out of a protected directory appears as a delete plus an add. `dirty` must be false.
- **`commits`** is the last subject field: every commit of `git rev-list --reverse --topo-order <mergeBase>..<head>`, oldest first, each with its own `changedPaths` (diffed against the first parent, also for merge commits). It comes from the trusted CI job, never from the change. The list is limited to 2000 commits and the last element must be the head commit. The job needs full history (`fetch-depth: 0`, `GIT_DEPTH: 0`, `fetchDepth: 0`) and runs one `git diff-tree` per commit. With `lifecycle.sequencing: strict` the gate blocks a change whose code was committed before the design deliverable and its approval. This checks only the supplied PR commit order. Strict mode needs an early signed quorum for human gates. Attested votes alone cannot prove order. G1 cannot prove when local work began. It does not prove what happened on someone's machine: work done earlier and committed later, or history rewritten before the push, looks the same. `recorded` only reports it.
- **`contentTree`** is the head tree with the signed approval files removed. Only an index entry whose path is exactly `.ai/changes/<one segment>/approvals/<name>.json` (`<name>` matching `[a-z0-9][a-z0-9._-]{0,63}`) and that is a regular file (mode 100644 or 100755; not a symlink, not a gitlink) is removed. A payload, a subdirectory, another extension or a link placed under `approvals/` stays in `contentTree`, so it changes the subject and makes the approvals already given stale. Committing a genuine approval file does not. `headTree` still identifies the exact commit and is what check results are bound to (`CHK-STALE`).
- **`actors`** is the sorted, unique exclusion set from [G1 §2.4](../../protocol/governance/g1/README.md#24-caller-supplied-inputs). Include the authenticated PR or MR owner and every authenticated pusher, including earlier pushes. Add both platform-linked accounts for every commit author and committer. Any matching approver is excluded. Stop before the gate on incomplete coverage or unresolved identities. A profile that cannot supply this evidence cannot claim conformance.
- **Checks** are the CI platform's own job conclusions mapped to `passed|failed|skipped|not_run|unknown`. Only `passed` satisfies a required check. Claims written in the repository are never read. On GitHub they are read from the actions API for the exact head SHA and the exact workflow file path (not by check name alone); anything other than `success` is a non-passed outcome and a missing run gives no result (`CHK-MISSING`). The test workflow file is part of the PR and can be edited by it, which is why `.github/` is a protected path.
- **Inputs set by the CI.** `now` and the policy path in `request.json` are written by the CI job and must never come from the PR.
- **Approval age.** Approvals older than the policy's maximum age do not count, and an approval outside its own `issuedAt`/`expiresAt` window does not count either; both are judged against `now`, which the CI sets.
- **Rejections.** A signed `reject` file committed in the PR is advisory: its author can delete it. Durable rejections must come from platform attestations (for example a review state recorded by the hosting service for the head SHA).
- **Approvals** are signed `approvals/*.json` files (verified against keys in the trusted policy) and, optionally, attestations built from the platform. A GitHub review does not carry a gate id or subject digest by itself; mapping it to one is a company decision (see the comment in `aip-gate.yml`).
- **Re-run on every push.** A contributor can deliver several signed files in one commit. External attestations arrive separately. Configure the gate to run on every push to the PR (`synchronize` on GitHub, "update source branch" on Azure) and never to skip or cache a verdict from an earlier commit. The GitHub template also runs on `opened`, `reopened`, `edited` (a changed base branch) and `ready_for_review`, with one concurrency group per PR. A change to the bound content tree invalidates tree-bound approvals. Adding only valid approval files still requires a fresh head check.
- **Stale green.** A green gate computed against an old base can go stale when the base branch moves. Require branches to be up to date before merging, or use a merge queue (GitHub merge queue, GitLab merge trains, Azure build expiration). With a GitHub merge queue the required workflow must also run for `merge_group`, otherwise the queue never completes; see the notes in `aip-gate.yml`.
- **Change record.** Exactly one `.ai/changes/<id>/` directory must be added or modified by the PR; the templates fail on zero or more than one.
- **Line endings.** The gate hashes bytes, and the `change` commands hash the working tree. With Git's Windows default `core.autocrlf=true`, governed files sit in the working tree with CRLF while CI reads LF. Observed in CI on a scratch repository: always `CHG-POLICY-STALE` (the record pinned the CRLF policy digest) and the notice `AUTH-STALE-POLICY` for approvals signed on that checkout; `STG-DIGEST-MISMATCH` only for a deliverable that had CRLF when it was submitted; `ADP-STALE` only when an adapter digest line was computed from the CRLF policy. Copy `templates/g1/gitattributes.example` to `.gitattributes` (`eol=lf` for `.ai/**`, the adapters and the CI scripts) before the first commit of governed files. If governed files are already committed, `git add --renormalize .` is not enough: it does not rewrite the working tree (and with `core.autocrlf=true` the committed blobs are usually LF already). Commit `.gitattributes`, renormalize, delete the governed working copies and check them out again, then fix the digests and sign again; the exact commands are in `templates/g1/README.md` ("Repair when governed files were already committed").
- **Lock and temporary files.** Ignore the persistent `.ai/changes/<id>/.change.lock` and temporary files (`.ai/changes/*/.change.lock`, `.ai/changes/**/.*.tmp-*`). The OS releases the write lock on process exit. Do not remove the lock file while authoring is active.
- **Policy changes.** The protected base policy governs the PR. Its adapters must carry the proposed policy digest (`ADP-STALE` with `detail=head-policy` otherwise). G1 reads the proposed policy as bytes for that digest. The current policy check therefore leaves schema, floors and upper-layer validation of a proposed replacement to a separate pre-merge check. After an approved policy revision becomes the protected base, open changes pinned to the old policy must be updated and their approvals renewed. [Adoption guide](../../templates/g1/README.md)
- **Open pull requests when a policy change merges.** The old policy pin and approvals become stale (`CHG-POLICY-STALE`, `AUTH-STALE-POLICY`). Adapters that still carry the old digest report `ADP-STALE`. Bring the new protected base into the change using a history update allowed by the host profile, align the policy pin and adapters, then renew approvals against current evidence. The [change guide](../../templates/g1/change/README.md#open-pull-requests-after-a-policy-change) covers the development and verifier-only paths. Policy transitions were outside the GitHub Free App pilot.
- **One job per check id.** Every check id in the policy's `checks` needs a CI job of the same name (GitHub: job `name`; GitLab: job name; Azure: job `displayName`) and an entry in the gate's check list (`CHECK_IDS`). The templates ship four placeholder jobs that fail until you wire the real command. A required check with no job is `CHK-MISSING`.

Files: `templates/g1/ci/` (scripts), `templates/g1/gitattributes.example`, `templates/g1/github/aip-gate.yml` and `templates/g1/github/aip-checks.yml`, `templates/g1/gitlab/aip-gate.gitlab-ci.yml`, `templates/g1/azure/aip-gate.azure-pipelines.yml`, `templates/g1/CODEOWNERS.example`.

### Protected identity collectors

The pilot rejects single-parent commits attributed to `web-flow` as committer, including web edits. Only the verified two-parent web merge exception applies.

Install the executable and Node.js helpers on the protected base under `.ai/ci/`. The trusted job passes four arguments in order — repository identifier, PR or MR number, exact base SHA and head SHA. The operator supplies the provider implementation with read-only access to a persistent authenticated history. Resolve aliases and renames or stop. Confirm that the head is the actual PR tip and that the base is the protected target. Never accept a synthetic merge ref or an artifact from a PR job as the identity source.

| Profile | Protected executable | Evidence version | Repository identifier |
|---|---|---|---|
| GitHub | `collect-github-push-actors` | `g1-github-actor-evidence-2` | owner/repository |
| GitLab (experimental, NOT_RUN) | `collect-gitlab-actors` | `g1-gitlab-actor-evidence-2` | MR project ID |
| Azure (experimental, NOT_RUN) | `collect-azdo-actors` | `g1-azdo-actor-evidence-2` | PR repository ID |

Return one object on stdout. Use a decimal string for the request number. This GitHub example illustrates the shape for a one-commit range.

```json
{"schemaVersion":"g1-github-actor-evidence-2","repository":"org/project","pullRequest":"42","base":"<base SHA>","head":"<head SHA>","complete":true,"owner":"requester","pushers":["developer","earlier-contributor"],"attributions":[{"sha":"<head SHA>","author":{"id":31,"login":"writer","type":"User"},"committer":{"id":32,"login":"recorder","type":"User"},"webMerge":false}]}
```

All three jobs require `make-platform-actors.mjs`. It requires v2, checks scope and an exact one-to-one match with local `git rev-list base..head` in a full checkout, then emits the union. The collector must validate account types and completeness upstream. A JSON flag cannot authenticate evidence. GitHub additionally requires `make-github-actors.mjs`, which checks the event owner and requires a synchronize sender in `pushers` itself. Set `webMerge` only for a [verified web-flow merge](g1-free-pilot.md#commit-attribution). Both accounts remain in the set. Never upgrade v1 by relabeling it.

For GitLab and Azure use canonical unprefixed platform IDs as strings in `owner`, `pushers` and each `{"sha":"<commit SHA>","author":"writer","committer":"recorder"}`. The helper adds `gitlab:` or `azdo:`. The GitLab example requires the current, source and target projects to match and the target branch to be protected. For Azure, bind the actual PR repository in protected configuration if the pipeline runs from another repository. The operators must qualify the provider APIs, repository binding and fetch configuration before use. Neither template falls back to the trigger or requester.

Attribution only adds exclusions. It cannot authenticate a push or prove authorship. Forged metadata can hide a contributor or exclude an innocent reviewer. `Co-authored-by` trailers and collusion are outside this check.

**Delivering signed approvals.** The approver signs separately and gives only the signed bytes to an existing contributor to the change. That contributor must commit the bytes unchanged and push the commit. An approver who authors, commits or pushes their own approval enters `actors` and loses that vote. This applies even when the commit contains only approval files. Excluding those files from `contentTree` preserves the approved subject and gives no exemption from separation of duties. Re-run the gate on the new head.

### Policy layers

A company can stack standards: organization, domain, project, repository. The repository's own policy (`trusted/.ai/standards/aip-governance.yaml`) is the one evaluated. Higher layers are listed in the request's `parentPolicies`, most general first (organization, then domain, then project), 0 to 8 unique paths. The repository policy may add requirements but never remove or weaken one of a parent's (`POL-LAYER-WEAKENED`, with the element in `ref`), and the final approval binds the digest of every parent.

Parent files must come from a trusted location outside the pull request, the same trust rule as the policy: a pinned checkout of a company policy repository at a protected ref (a commit SHA or a protected branch or tag), placed outside `head/`. In `merge` phase a parent that resolves inside `repoRoot` is refused (`IN-POLICY-UNTRUSTED`). Each platform template carries a commented, optional block for this (`github/aip-gate.yml`, `gitlab/aip-gate.gitlab-ci.yml`, `azure/aip-gate.azure-pipelines.yml`). The policy repository and its protected ref are part of what the gate depends on: protect them like the policy itself. The layer rules are in the spec, section 2.6.

## 3. What you must configure in the hosting service

No file in this repository can do these. Without them the gate is advice.

1. **Protect the target branch** (`main`, release branches). No direct pushes, no force pushes, no deletion.
2. **Require pull requests** to change it.
3. **Require the gate itself, not a status name.** A workflow added in the PR head can contain a job called `aip-gate` that posts a green status of that name, so a required status check matched by name alone proves nothing.
   - Using the shared GitHub Actions App identity alone is unsupported.
   - GitHub protected-workflow template: pin the required workflow by repository, protected ref and path. The GitHub Free App pilot pinned the required check to a dedicated App ID. Use the authority of the chosen profile when configuring the required check. [GitHub Free pilot results](g1-free-pilot.md)
   - GitLab: a compliance pipeline / pipeline execution policy (required pipeline configuration), or a pipeline configuration taken from a separate protected project; then "Pipelines must succeed".
   - Azure DevOps: a required build validation policy that references one pipeline whose YAML lives in a protected repository and branch.
   - The bundled GitHub protected-workflow, GitLab and Azure templates remain unqualified. Verify that the host recognizes only the configured authority before relying on a template.
   - Also make sure a *skipped* job cannot satisfy the requirement: on GitHub a skipped required job counts as success, so the gate job has no `if:` condition.
4. **No bypass, administrators included.** Enable "include administrators" / disable bypass lists, or restrict them to a break-glass group whose use is audited and reviewed.
5. **Protect the pipeline definition, the policy and the adapters.** Put everything the gate depends on and every agent instruction surface in CODEOWNERS (`templates/g1/CODEOWNERS.example`) and require Code Owner review: `.ai/standards/` (policy), `.ai/personas/`, `.ai/ci/`, `.github/` (whole directory: workflows, CODEOWNERS, copilot instructions), `.gitlab-ci.yml`, `.gitlab/`, `azure-pipelines.yml`, `.azure-pipelines/`, `CODEOWNERS`, `.claude/`, `.codex/`, `.cursor/`, `.gemini/`, `**/AGENTS.md`, `**/CLAUDE.md`, `**/GEMINI.md`, `**/SKILL.md`. List the same paths in the policy's `protectedPaths` (the template policy does): the gate then forces `high` risk and requires a policy owner approval. The two controls overlap on purpose.
6. **Run the definition from the trusted side.** GitHub: `pull_request_target` for the gate (never for anything that executes PR code; tests live in `aip-checks.yml` on `pull_request`). GitLab: pipeline configuration from a separate protected project or a pipeline execution policy. Azure: pipeline defined from a protected repository, plus a required-template check.
7. **Restrict workflow runs from forks.** Require approval before workflows run for outside contributors, or disable fork PRs. A run from a fork must never receive secrets.
8. **Keep approver keys out of agent reach.** Approvers sign on their own device or in a key store the agent session cannot read (no key file in the repository, in CI secrets or in an agent's environment). An agent must never hold a key; the policy cannot register one.
9. **Test jobs get no secrets.** Jobs that execute PR code run with a read-only token, without secrets, as separate jobs from the gate, on ephemeral runners.
10. **Pin everything the gate runs.** Actions by full commit SHA, the `aip` binary by pinned tag or SHA-256, built or downloaded on the trusted side only.

## 4. What each control stops

| Attack or mistake | Stopped by | Why |
|---|---|---|
| Agent edits the policy in the PR | Policy read from the target branch; `protectedPaths`; CODEOWNERS | The proposed policy is read for its adapter digest. The protected base governs the verdict. The change is `high` risk and needs a policy owner (`GATE-POLICY-OWNER-MISSING`) |
| Agent edits the workflow in the PR | `pull_request_target` / definition from a protected source; CODEOWNERS; protected paths | The run uses the base definition; the edit takes effect only after a reviewed merge |
| Agent forges an approval file | Ed25519 signature checked against keys in the trusted policy | An unsigned or wrongly signed file never counts (`AUTH-BAD-SIGNATURE` for a wrong signature, `AUTH-UNKNOWN-APPROVER` or `AUTH-UNKNOWN-KEY` for an approver or key id the trusted policy does not hold); a key added to the PR's policy copy is not trusted |
| Developer skips the local tool | Required status check | The local run was never the gate |
| Admin bypass | "Include administrators", no bypass list | Only configuration closes this; the gate cannot see a bypass |
| Changed approval subject | Recompute the bound subject on every push | `AUTH-STALE-SUBJECT` for changed subjects. Deliverable gates also bind prerequisite deliverables and the stage’s events and decisions |
| Approval commit invalidates other approvals | `contentTree` excludes `approvals/` | Committing an approval does not change what the others are bound to |
| Test job exfiltrates secrets | No secrets in jobs that run PR code; separate job; read-only token | There is nothing to steal; the gate job runs no PR code |
| PR code runs inside the gate job ("pwn request") | `head/` is data only, `persist-credentials: false`, binary and scripts from the trusted side; PR code runs only in `aip-checks.yml` on `pull_request` | Nothing from `head/` is executed with base trust; the checks workflow has no secrets and a read-only token |
| Spoofed required check (PR adds a job named `aip-gate`) | Ruleset "Require workflows to pass" pinned to the base-branch workflow, or a check bound to a specific app/source | A name-only required check cannot tell the real gate from a lookalike |
| Payload or link planted under `approvals/` after approval | `contentTree` removes only exact `approvals/<name>.json` regular files | Anything else changes the subject: `AUTH-STALE-SUBJECT` |
| Author approves own change under another producer id | Include the owner, all authenticated pushers and both mapped roles per commit | Mapped identities can be falsely attributed |
| Stale green after the base moved | Up-to-date branch requirement or merge queue; re-run on `edited` and every push | The verdict is recomputed against the current base |
| Code written before the design was approved | `commits` from the trusted CI plus `sequencing: strict` | Blocks when a code commit precedes the design deliverable or its approval in the PR history; cannot see local work committed later or rewritten history |
| Check results from another commit | `checks.headTree` must equal `subject.headTree` | `CHK-STALE` |

## 5. What this does not protect against

- **A compromised administrator** who can change branch protection, edit the required check or merge past it. Audit logs and a second person are the only answer.
- **A stolen or misused approver key.** A signature proves possession of a key, not who typed. Key custody, rotation and revocation are owner/security-owner decisions that G1 does not make.
- **A malicious or compromised trusted CI runner, or a compromised `aip` binary or action.** The gate trusts the job that runs it. Pinning reduces, not removes, supply-chain risk.
- **Vulnerabilities in the checks themselves.** A test that is weak, flaky or edited in the same PR can pass while the code is wrong. Test configuration should be a protected path; the gate only knows each check's conclusion. Code running inside a test job may also be able to influence that job's result.
- **A wrong policy.** The gate enforces the policy exactly as written, including a too-permissive one.
- **Content correctness.** The gate checks that stages, approvals and digests are consistent, not that a design or a review is good.
- **Anything outside the merge boundary**, such as direct database changes, deploys that bypass the repository, or a different branch that is not protected.
- **Platform mapping of reviews.** Attestations from platform reviews are only as strong as the company's mapping and the platform's own identity controls.

## 6. Checklist before relying on the gate

- [ ] The host requires the configured publishing authority on every protected branch: the pinned workflow for the template or the dedicated App for the App profile. Verify both the check source and how skipped evaluations are handled.
- [ ] Branches must be up to date before merging, or a merge queue is used.
- [ ] `.gitattributes` pins `eol=lf` for `.ai/**`, the adapters and the CI scripts (`templates/g1/gitattributes.example`).
- [ ] Each policy check id has a CI job of the same name, wired to a real command.
- [ ] The protected collector covers the owner, every push and both mapped accounts per commit. The job passes the complete union to `make-subject` and stops on missing mappings.
- [ ] Administrators cannot bypass; any break-glass path is audited.
- [ ] Workflow, CI scripts, policy and adapters are in CODEOWNERS and `protectedPaths`.
- [ ] The pipeline definition and the policy are taken from the target branch.
- [ ] Fork workflow runs need approval and get no secrets.
- [ ] The `aip` binary and all actions are pinned (`TODO(company): pin` markers resolved).
- [ ] The gate runs on every push; no verdict is reused across commits.
- [ ] Approver keys are held by humans, outside the repository and CI.
- [ ] One negative run was observed in a real pipeline (for example an unsigned approval gives `blocked`, exit 4). Until then the templates are `NOT_RUN`.
