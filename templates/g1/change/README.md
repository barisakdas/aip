# Change record layout

Status: candidate template, not an Accepted AIP contract.

Each change lives in its own directory in the repository:

```text
.ai/changes/<changeId>/
  change.yaml          the change record (skeleton: change.yaml in this directory)
  analysis.md          one deliverable file per stage, named in change.yaml
  design.md
  develop.md
  review.md
  qa.md
  security.md
  approvals/           signed approval files, one JSON file per approval
    g-design-approver-one.json
```

- `change.yaml` lists one entry per stage (producer, deliverable path and SHA-256, cited sources, `escalate`, time) and the decision log. Deliverable paths are relative to the change directory and may not leave it.
- Deliverables are written by the persona filling the stage (human or agent), following its brief.
- `approvals/` holds human approvals only. An agent must never create or edit files there; a file without a valid signature never counts.

## The short way: `aip change` commands

The `change` writing commands require the experimental development build. With the verifier-only build, use the [manual path](#by-hand-what-the-commands-do-for-you) below. The development commands write the change record for you: no `request.json`, no event request, no YAML to append, no digest to compute, no sign request. Everything below runs from the repository root (add `--repo <dir>` otherwise); each command also takes `--change <changeId>` and prints one `wrote <path> (<effect>)` line per file. Add `--dry-run` to see the bytes without writing. Time comes from the clock; `--at <RFC 3339 UTC>` fixes it.

```sh
C="--change chg-0001"
aip change init $C --title "Short description" --requester human:requester-id
aip change decision add $C --kind blocking-question --stage analysis --text "Which export format?"
aip change decision resolve $C --id d1 --resolution "CSV" --by human:requester-id
aip change claim  $C --stage analysis --actor agent:session-0001:claude-code      # ...then write analysis.md
aip change submit $C --stage analysis --actor agent:session-0001:claude-code --deliverable analysis.md --source "jira-work-items@ITEM-123 rev 4@file:../aip-local/ITEM-123.txt"
# claim and submit each further stage the same way; also: handoff, release, return, reopen
aip change status                         # where the change stands (read-only; finds the change when there is only one, see below)
aip change repin $C                       # only after a policy change merged into the target branch (see below)
aip change convert $C --format json       # only when a long record outgrew change.yaml (see below)
aip change approve $C --gate g-analysis --approver approver-one --key ~/aip-keys/approver-one.pem --reason "Read the analysis and the decision log"
aip change check $C                       # the verdict for the request built in memory (read-only)
```

Rules that matter:

- The commands rewrite `change.yaml` in one canonical form (keys in specification order, strings double-quoted, LF). **They do not keep comments.**
- They write only under `.ai/changes/<changeId>/` (the change file and `approvals/`). Deliverables stay yours to write.
- `submit` takes the deliverable digest from the file and writes the stage entry; `--escalate` and repeated `--source` set `escalate` and the cited sources. A source is `<sourceId>@<version>@<sha256 of the content you read>`, or `<sourceId>@<version>@file:<path>` to let the command hash a saved copy of that content (keep it outside the repository); see `templates/g1/mcp/README.md` for where the content comes from per source. `return` needs `--target` and `--reason`; `handoff` needs `--to`.
- **Which change a branch belongs to.** One directory per change stays under `.ai/changes/`, merged ones included (they are history). The change of a branch is the one change directory its pull request adds: the gate enforces one new record per pull request (`CHG-RECORD-NOT-NEW`, `CHG-FOREIGN-RECORD`). `status` and `check` without `--change` use the only change directory when there is exactly one; with `--subject <subject.json>` they use the change directory that subject's changed paths add; otherwise they refuse and list the candidates, most recently modified record first. They never guess from verdicts. Every writing command needs `--change`.
- A refusal prints `hint:` lines: where a missing file was looked for, the expected form of a value, who holds a stage (`detail=not-holder`, `claim-not-stale`), which dependency is not yet submitted and its state (`detail=dependency:<stage>`), that `handoff`, `release`, `return` and `reopen` need `--reason`, which stages a gate binds that are not yet submitted, and what `ref=<n>` of `LIF-EVENT-INVALID` means: the position of the offending event in the event log (1 = the first; a refused new event has the position after the last one).
- **`reopen`** needs `--reason` and may be run only by the stage's last submitter. It sends the stage and every stage that depends on it (transitively) back to `returned` (a `pending` stage stays `pending`), and the approvals bound to them become stale. Each of them is then claimed and submitted again.
- **`--source …@file:<path>`** resolves the path against the current directory. In Git Bash write `C:/Users/...`, not `/c/Users/...`: Git Bash converts a POSIX path only when it is a whole argument, not inside a flag value, so `aip.exe` receives `/c/...` and cannot read it (the refusal then says the file cannot be read).
- **One writer at a time.** A writing command holds `.ai/changes/<changeId>/.change.lock` while it reads and writes; a second one waits up to 2 seconds and is then refused with `CHG-LOCKED`. `CHG-LOCKED` and `CHG-CONCURRENT-MODIFICATION` mean: run the same command again (it re-reads the record; it may then be refused for a real reason, for example the stage was claimed meanwhile). Put `.ai/changes/*/.change.lock` and `.ai/changes/**/.*.tmp-*` in `.gitignore`. The OS releases the lock when the process exits. Keep the persistent lock file in place.
- **Parent policy layers.** When the CI passes `parentPolicies`, give the same files, in the same order, with `--parent-policy <file>` (repeatable) to `approve`, `status` and `check`; the final gate binds every layer's digest, so `g-final` signed without them is stale in CI.
- **A pull request that changes the policy** is judged by the policy of the target branch, and its record pins that one: add `--policy <copy of the base policy>` (`git show origin/main:.ai/standards/aip-governance.yaml > ../base-policy.yaml`) to every `change` command of that pull request, otherwise they report `CHG-POLICY-STALE` against the new copy. Update the adapters' digest line to the new policy in the same pull request (adoption guide, step 4).
- **After a policy change merges**, follow the [policy update steps](#open-pull-requests-after-a-policy-change).
- **Record size.** A `change.yaml` holds about 100 to 120 events and decisions together: the YAML limits of the safe subset (D3: 65,536 bytes and 2,048 parser events per file) apply to every YAML document the gate reads and are not raised for the change record. A command that would write past them is refused with `CHG-RECORD-TOO-LARGE-FOR-YAML` and nothing is written. Run `aip change convert --change <id> --format json` once: it writes the same record as `change.json` (up to 1 MiB, enough for the lifecycle's 2,000 events) and removes `change.yaml`; then repeat the refused command and commit both file changes. Conversion is one-way. It preserves events and decisions. Committing the format change changes `contentTree` and requires fresh tree-bound approvals. Adding only approval files preserves `contentTree`. A change you expect to be long can start as JSON: `aip change init --format json`. If a conversion is interrupted and both files exist (`IN-CHANGE-AMBIGUOUS`), retry the conversion. Removal requires identical replacement bytes. Stop on any mismatch.
- **Blocking questions.** The specification (G1 §2.2) lets the author of the change record any status and resolution: they are records, not authenticated facts, and `decision resolve` accepts `--by human:<id>` or `agent:<id>`. An open blocking question blocks the merge (`DEC-BLOCKING-OPEN`). Any blocking question, open or answered, makes its stage's gate human, and that gate's subject binds the decisions of the stage, so the answer becomes binding only when a human approves that gate (editing it later makes the approval stale). Agents: stop the work that depends on a blocking question until a human has answered, and record who answered (`--by human:<id>`).
- **A hand-edited `change.yaml` that does not parse** is reported as `D3-SYNTAX` with a line. The YAML parser names the line where the enclosing mapping or list starts (for example `policy:` or `events:`), which is not always the faulty line: look at the lines after it. Stage entries need every field of the skeleton, including `sources: []` when no source was cited.
- **Line endings.** `status` and `check` print a `notice:` line for each governed file they read (policy in the repository, change file, deliverables, adapters) that has CR LF line endings in this checkout while `.gitattributes` pins none (no `eol=` or `-text` rule): CI checks out other bytes and may block where the local run passes. See "Line endings first" in the adoption guide.
- A refused command exits 4, prints `finding` rows (for an event, `detail=` names the broken rule) and writes nothing.
- `approve` is for humans only. The **private key file must lie outside the repository** (inside `--repo` it is refused: `CHG-KEY-INSIDE-REPO`); it prints the subject digest and the approval brief before signing and writes `approvals/<gate>-<approver>.json`. It never prints key material.
- **Tree-bound gates** (`g-review`, `g-final`, and any stage with `subject: tree`) need the CI's `subject.json` and `checks.json` (see below) and the trusted policy: add `--subject subject.json --checks checks.json --policy <trusted policy>` to `approve` (and to `status`/`check` for the merge phase). Deliverable-bound gates need none.
- Order still matters: sign the tree-bound approvals after the last event and the last code commit (see "Order of the last steps").
- CI keeps using `aip gate check <request.json>`; the verdict never depends on which tool wrote the record.

**Long actor strings.** There is deliberately no ambient configuration (the CLI reads no environment and no settings file). Use a shell alias or function instead, for example in Git Bash:

```sh
A="--change chg-0001 --actor agent:session-0001:claude-code"
aip change claim  $A --stage design
aip change submit $A --stage design --deliverable design.md
```

or in PowerShell: `$A = @('--change','chg-0001','--actor','agent:session-0001:claude-code'); aip change claim @A --stage design`.

## Resuming in a new session

Start from `aip change status`, not from memory: it lists each stage's state and holder, the legal next events, the open questions with their text (`resume question d1 text="..."`) and the gates short of approvals.

- **The same agent role or person resumes its own work:** continue under the same actor id (the `--actor` value that holds the stage). The holder is compared by `actor.id`, so the tool or session behind it may change.
- **Someone else takes over a stage another actor holds:** the holder records `aip change handoff --to <new actor> --reason "..."` (or `release` with a reason, after which anyone allowed may `claim`). Never use the holder's id, or a human's id, to get past this: the record would then say that actor did the work.
- **The holder is gone:** once its claim is older than `lifecycle.claimTtlHours` (default 72 hours), another actor may take it over with `aip change claim`. `aip change status` shows the time as `takeover-after=<time>`, and a refused takeover names the holder and that time.

## By hand (what the commands do for you)

Everything below is the manual path: the same files and rules, written without the commands. It is the fallback when you cannot run `aip change`, and it shows what the commands produce.

## Open pull requests after a policy change

The old policy pin (`CHG-POLICY-STALE`) and signatures (`AUTH-STALE-POLICY`) go stale when the new policy becomes the protected base. Adapters that still carry the old digest report `ADP-STALE`.

1. Bring the new protected base into the branch through an update the host profile supports. The GitHub Free App pilot uses same-repository, append-only branch history and did not test policy transitions. Rebases and force pushes are outside that profile.
2. Align the adapters with the new base policy. In a development build, run `aip change repin --change <id>` to write the new policy pin and list stale approvals. In a verifier-only build, update `policy.policyId`, `policy.revision` and `policy.sha256` in `change.yaml` or `change.json` by hand. Use the ID, revision and SHA-256 of the exact protected policy bytes.
3. Commit the updated record and any adapter changes. Regenerate the subject and obtain fresh trusted check evidence for tree-bound gates. Each approver signs again using `aip change approve` in a development build or the [manual signing steps](#how-a-human-approves) with the verifier-only build. Submit the renewed approvals through the normal PR path and wait for the host verdict on the resulting head.

## Lifecycle

Each stage moves through states: `pending` -> `claimed` (someone holds it) -> `submitted` (deliverable done). A review that finds a problem `return`s the stage that must be reworked, which sends it back to `claimed` or `pending` for rework. The history lives in the `events:` list of `change.yaml`: `claim`, `handoff`, `release`, `submit`, `return`, `reopen`, hash-chained and append-only.

- `aip gate status <request.json>` is read-only. It shows each stage's state, holder, the next legal events and what to resume. Run it before you start and when you resume in a new session.
- By hand: `aip gate event <event-request.json>` prints the next legal event. That command writes no file (`aip change <verb>` does): append the printed event to `events:` yourself. Do not hand-write `prev`, and never edit or reorder earlier events.
- A `return` needs a reason. A returned stage invalidates the approvals given for it (and for the stages that depend on it), so they must be signed again after the rework.

## The local `request.json`

`aip gate status`, `gate event`, `gate subject`, `gate check` and (through its `request` field) `approval sign` all start from one request file (`g1-request-1`). Relative paths in it resolve against the directory of the request file. Keep it, and the other local files below, outside the repository (for example in a sibling directory `aip-local/`), so they never dirty the tree or get committed.

| Field | Meaning |
|---|---|
| `schemaVersion` | `g1-request-1` |
| `phase` | `design` (early feedback, no code diff yet) or `merge` |
| `now` | UTC time, `YYYY-MM-DDTHH:MM:SSZ`. Locally it comes from your own clock (`date -u +%Y-%m-%dT%H:%M:%SZ`); CI writes its own and never takes it from the pull request. Required |
| `policy` | The policy file. In `design` phase the repository copy is fine; in `merge` phase it must lie outside `repoRoot` (a copy of the target branch version, for example `git show origin/main:.ai/standards/aip-governance.yaml`) |
| `policyPath` | Repository-relative path of the policy (`.ai/standards/aip-governance.yaml`). Required for `merge`, optional for `design` |
| `repoRoot` | The checkout of the change |
| `change` | The change directory, exactly `<repoRoot>/.ai/changes/<changeId>` |
| `subject`, `checks` | `merge` only: the `subject.json` and `checks.json` the trusted CI produces. Forbidden in `design` |
| `attestations`, `parentPolicies` | Optional (platform review attestations; organization or domain policy layers) |

Design phase (analysis and design work, before any code; no `subject`, no `checks`):

```json
{"schemaVersion":"g1-request-1","phase":"design","now":"2026-12-09T12:30:00Z",
 "policy":"../repo/.ai/standards/aip-governance.yaml","repoRoot":"../repo",
 "change":"../repo/.ai/changes/chg-0001"}
```

Merge phase (what the approver of a tree-bound gate uses; same shape as the CI request):

```json
{"schemaVersion":"g1-request-1","phase":"merge","now":"2026-12-09T12:30:00Z",
 "policy":"trusted/.ai/standards/aip-governance.yaml","policyPath":".ai/standards/aip-governance.yaml",
 "repoRoot":"../repo","change":"../repo/.ai/changes/chg-0001",
 "subject":"subject.json","checks":"checks.json"}
```

The event request for `aip gate event` names that file (`request`, relative to the event request) and adds the event: `{"schemaVersion":"g1-event-request-1","request":"request.json","type":"claim","stage":"review","actor":{"kind":"agent","id":"copilot-review-311","tool":"copilot"},"at":"2026-12-09T12:00:00Z"}`. A submit names the deliverable file (relative to the change directory; it defaults to the stage entry's path), and `gate event` computes its digest: `{"schemaVersion":"g1-event-request-1","request":"request.json","type":"submit","stage":"review","actor":{"kind":"agent","id":"copilot-review-311","tool":"copilot"},"at":"2026-12-09T12:40:00Z","deliverable":"review.md"}`. By hand you then also write the stage entry so that it matches the event: `producer` = the actor (kind and id), `deliverable` = `{path: review.md, sha256: <the printed deliverableSha256>}`, otherwise `LIF-SUBMIT-MISMATCH`. The sign request for `aip approval sign` is `{"schemaVersion":"g1-sign-request-1","request":"request.json","gateId":"g-review","decision":"approve","approverId":"approver-one","keyId":"k1","keyFile":"<path to your private key>","issuedAt":"2026-12-09T12:30:00Z","expiresAt":"2026-12-16T12:30:00Z","reason":"..."}`.

### Getting `subject.json` for a tree-bound gate

Gates bound to a deliverable (`g-analysis`, `g-design`) need only the design-phase request. Gates bound to the tree (`g-develop`, `g-review`, `g-qa`, `g-security`, `g-final`) need a merge-phase request, so the approver needs `subject.json` and `checks.json`:

- **Download the artifact** the CI gate job publishes (`aip-verdict` on GitHub and Azure, the job artifacts on GitLab): it holds `subject.json`, `checks.json`, `request.json` and `verdict.json`. Use the files of a run for the commit you are approving.
- **Or build it locally**: commit everything first (a dirty tree gives `SUBJ-DIRTY`), then run `make-subject.sh` (or `.ps1`) from `.ai/ci/` against the same base commit CI used (the `baseCommit` value in the artifact's `subject.json`; a different base changes the digest) and the head, with a separate `--actor <platform id>` for the authenticated PR owner, every authenticated pusher and both platform-linked accounts of every commit (stop if any evidence is missing), and write the output outside the repository. The base is part of what you sign, so a local file with another base gives approvals that CI reports as `AUTH-STALE-SUBJECT`. `checks.json` from `make-checks` must carry the same `headTree`.

## Order of the last steps

Approvals for tree-bound gates (`g-develop`, `g-review`, `g-qa`, `g-security`, `g-final`) bind the content tree, which includes `change.yaml` and the code. At medium risk only `g-review` and `g-final` need a human. A later change to that tree makes these approvals stale (`AUTH-STALE-SUBJECT`). Adding only the designated approval files leaves the content tree unchanged.

1. Finish the code and every deliverable.
2. Record the last lifecycle events (`aip change submit`, or `aip gate event` by hand), including the final `submit` of each stage, and commit.
3. Commit the last code change, if any. Re-run the checks.
4. Build `subject.json` for that commit and read `aip gate subject`.
5. Sign the tree-bound approvals. Give only the signed bytes to an existing contributor to this change. That contributor must commit the files unchanged and push the commit. An approver who authors, commits or pushes the approval is a contributor and their approval does not count, even if the commit contains only approval files.

Deliverable-bound approvals (`g-analysis`, `g-design`) bind the stage’s own events and decisions, its deliverable and all prerequisite deliverables. Early signatures remain usable while the bound inputs, authority and validity window still match.

Traps (each is stated in the G1 spec):

- Event times must not go backwards (`at` is no earlier than the previous event) and may be at most 5 minutes after `now`; otherwise `LIF-EVENT-INVALID`.
- An approval whose `issuedAt` is later than `now` does not count (`AUTH-NOT-YET-VALID`). Set `issuedAt` to your current time, not a future one.
- A `return` needs the returning stage to be held (claimed). A submitted stage has no holder, so its last submitter must first `reopen` it, then `claim` it, then `return` the other stage.

## How a human approves

1. Run `aip gate subject <request.json>`. It prints each gate's subject digest and the approval statement fields. Read the deliverables, the decision log (especially open assumptions) and the diff.
2. `aip change approve` does steps 1 and 2 in one command. By hand, run `aip approval sign <sign-request.json>` with your own private key (it never enters the repository). The sign request must carry a `reason` (1 to 500 characters): it is signed with the approval and is the recorded rationale of your decision. It prints a signed approval on stdout; save it as `approvals/<gate>-<approver>.json`.
3. Give the signed file to an existing contributor who will commit and push it as described in [step 5](#order-of-the-last-steps). Keep your signing key private. If the approved subject changes, review it and sign again.

The merge gate (`aip gate check`) counts only approvals that verify against the trusted policy.
