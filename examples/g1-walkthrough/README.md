# G1 walkthrough: one change through the governed gate

Status: example for the G1 candidate slice ([spec](../../protocol/governance/g1/README.md)). Not an Accepted contract.

This directory is a complete, static input set for `aip gate check`. You can run it as it is. It is checked by `internal/e2e` (`TestWalkthroughExample`, `TestWalkthroughCommandsWriteTheRecord`, `TestWalkthroughReachesPass`), so the files, the commands and the expected output below stay correct.

It holds **no approvals and no keys**. Private keys are never committed. So the committed verdict is `blocked`, and step 5 shows how to reach `pass` with a throwaway key on your own machine.

## Layout

| Path | What it is |
|---|---|
| `trusted/.ai/standards/aip-governance.yaml` | The company policy as read from the protected target branch. A copy of the approvers and rules of [`templates/g1/policy/aip-governance.yaml`](../../templates/g1/policy/aip-governance.yaml), including its two distinct placeholder keys (all `0x00` and all `0x01` bytes). |
| `head/` | The checkout of the change under review (`repoRoot`). |
| `head/.ai/standards/aip-governance.yaml` | The policy copy inside the repository. The gate never reads it for rules; changing it is a protected, high-risk change. |
| `head/.github/copilot-instructions.md` | One agent adapter, with the line `aip-policy-digest: <SHA-256 of the policy>`. The other adapters the policy lists (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`) are deliberately left out: a missing adapter is not a finding, and copies at those names would act as live instructions for agents working in this repository. |
| `head/src/orders/` | The code change: new `export.go`, modified `service.go`. |
| `head/.ai/changes/chg-0042/` | The change record: `change.yaml`, written by the `aip change` commands of step 2, and one hand-written deliverable per stage. |
| `subject.json`, `checks.json` | What the trusted CI job supplies. Both were produced by [`make-subject.sh`](../../templates/g1/ci/make-subject.sh) and [`make-checks.sh`](../../templates/g1/ci/make-checks.sh) on a throwaway git repository holding these files (base commit: policy, adapter, `go.mod`, the old `service.go`); the commit and tree ids are opaque values to the gate. `subject.json` also carries `actors`, the authenticated PR owner and all pushers plus both platform-linked identities for every commit (this synthetic example uses one identity, `github:mehmet`): an approver whose `platformIds` appear there counts on no gate (`SOD-APPROVER-IS-AUTHOR`). |
| `request.json` | The one file `aip gate check` takes. Relative paths resolve against its directory. |
| `expected-gate-check.txt`, `expected-gate-check.json` | The exact output of `gate check` in step 4. |

## 1. The change

Finance wants orders exported as CSV (`chg-0042`). Only `src/orders/` changes. No risk rule of the policy matches those paths, so the change takes `risk.default`: **medium**.

## 2. Every stage, every persona

Every stage runs for every change. Risk only decides who operates each gate. The producers below are mixed on purpose: the verdict does not depend on who wrote what.

| Stage | Persona | Producer | Deliverable | Sources cited | Gate at medium |
|---|---|---|---|---|---|
| analysis | tech-lead | agent, Claude Code | `scope-and-impact.md` | jira-work-items | human, 1 design-authority |
| design | architect | agent, Claude Code | `design.md` | confluence-engineering-standards (mandatory for architect), jira-work-items | human, 1 design-authority |
| develop | developer | agent, Codex | `develop.md` + the code | confluence-engineering-standards | auto; checks `unit-tests`, `lint` |
| review | reviewer | agent, Copilot (a different producer id than develop) | `review.md` | confluence-engineering-standards | human, 1 change-authority |
| qa | qa | agent, Claude Code (another session) | `qa.md` | jira-work-items | auto; check `unit-tests` |
| security | security | human (`ilker`) | `security.md` | confluence-engineering-standards | auto; checks `sast`, `dependency-scan` |
| final gate | – | – | – | – | human, 1 change-authority |

Nobody wrote `change.yaml` by hand. People and agents wrote only the six deliverables (and the code); these commands, run from `examples/g1-walkthrough` with `--repo head --change chg-0042` added to each, wrote the record (specification §8.1):

```sh
A="aip change"; C="--repo head --change chg-0042"
$A init $C --title "Export orders as CSV" --requester human:mehmet
$A decision add $C --kind blocking-question --stage analysis --text "Should totals be written in major units (12.50) or minor units (1250)?"
$A decision resolve $C --id d1 --resolution "Minor units, as stored." --by human:mehmet
$A decision add $C --kind assumption --stage design --text "Order ids never contain a comma, so no CSV quoting is needed."
$A decision resolve $C --id d2 --status accepted --resolution 'Confirmed: ids match ^[A-Z0-9-]+$.' --by human:mehmet
JIRA="jira-work-items@SHOP-118 revision 3@895416d581668ed7e5897b03a5f8c24799ebf9a4383acc272dd24faa689b9ae5"
CONF="confluence-engineering-standards@Data formats standard version 12@1b979c4607dd189dadcc93110c99b7161b191a8becccb4b4ff7e5d7a7fea01cc"
T=agent:claude-session-0042-a:claude-code
$A claim  $C --stage analysis --actor $T          # ...then write scope-and-impact.md
$A submit $C --stage analysis --actor $T --deliverable scope-and-impact.md --source "$JIRA"
$A claim  $C --stage design --actor $T            # ...then write design.md
$A submit $C --stage design --actor $T --deliverable design.md --source "$CONF" --source "$JIRA"
D=agent:codex-task-7781:codex
$A claim  $C --stage develop --actor $D           # ...then write the code and develop.md
$A submit $C --stage develop --actor $D --deliverable develop.md --source "$CONF"
R=agent:copilot-review-311:copilot
$A claim  $C --stage review --actor $R
$A submit $C --stage review --actor $R --deliverable review.md --source "$CONF"
Q=agent:claude-session-0042-b:claude-code
$A claim  $C --stage qa --actor $Q
$A submit $C --stage qa --actor $Q --deliverable qa.md --source "$JIRA"
$A claim  $C --stage security --actor human:ilker
$A submit $C --stage security --actor human:ilker --deliverable security.md --source "$CONF"
```

Each command prints one line per file it wrote, for example `wrote .ai/changes/chg-0042/change.yaml (event 2 submit analysis)`; add `--dry-run` to see the bytes instead. Each command takes the time from the clock; the committed record was written with the `--at` times listed in [`walkthrough_test.go`](../../internal/e2e/walkthrough_test.go), which replays the commands and compares the result with the committed bytes. The commands own the format: keys in specification order, every string double-quoted, LF. A comment you add to `change.yaml` is dropped by the next command.

The decision log has one answered blocking question (`d1`, totals in minor units) and one accepted assumption (`d2`). `init` took the policy digest from the policy file, and every `submit` took the deliverable digest from the file and wrote the stage entry (producer, deliverable, sources, `escalate`, `createdAt`) to match its event.

The `events` list at the end of `change.yaml` is the lifecycle log (specification §2.7). The log has 12 events, and each one carries the SHA-256 of the previous event's canonical line (`prev`). Editing, removing or reordering an earlier event therefore breaks the chain (`LIF-EVENT-INVALID`). A submit records the deliverable digest, which must match the stage entry (`LIF-SUBMIT-MISMATCH`). `subject.json` lists the two commits of the pull request in order (`commits`): the analysis and design documents first, then the code.

## 3. Build the CLI

From the repository root:

```sh
go build -mod=vendor -o aip ./cmd/aip      # aip.exe on Windows
```

## 4. Check the change

```sh
cd examples/g1-walkthrough
../../aip gate check request.json          # add --json before "gate" for the JSON envelope
```

Exit code 4. Output (`expected-gate-check.txt`):

```text
aip gate check: blocked
phase: merge
change: chg-0042
policy: 3289d033f5ff376347667c5376c71bf2a906c91bf948b93933799e00ddeb2c51
layer acme-governance 1 3289d033f5ff376347667c5376c71bf2a906c91bf948b93933799e00ddeb2c51
risk: medium
path change-record .ai/changes/chg-0042/change.yaml
path change-record .ai/changes/chg-0042/design.md
path change-record .ai/changes/chg-0042/develop.md
path change-record .ai/changes/chg-0042/qa.md
path change-record .ai/changes/chg-0042/review.md
path change-record .ai/changes/chg-0042/scope-and-impact.md
path change-record .ai/changes/chg-0042/security.md
path medium src/orders/export.go
path medium src/orders/service.go
gate g-analysis human blocked 0/1 GATE-APPROVALS-MISSING
gate g-design human blocked 0/1 GATE-APPROVALS-MISSING STG-DEPENDENCY-BLOCKED
gate g-develop auto blocked 0/0 STG-DEPENDENCY-BLOCKED
gate g-review human blocked 0/1 GATE-APPROVALS-MISSING STG-DEPENDENCY-BLOCKED
gate g-qa auto blocked 0/0 STG-DEPENDENCY-BLOCKED
gate g-security auto blocked 0/0 STG-DEPENDENCY-BLOCKED
gate g-final human blocked 0/1 GATE-APPROVALS-MISSING
finding GATE-APPROVALS-MISSING gate=g-analysis stage=analysis
finding GATE-APPROVALS-MISSING gate=g-design stage=design
finding GATE-APPROVALS-MISSING gate=g-final
finding GATE-APPROVALS-MISSING gate=g-review stage=review
finding STG-DEPENDENCY-BLOCKED stage=design ref=analysis
finding STG-DEPENDENCY-BLOCKED stage=develop ref=design
finding STG-DEPENDENCY-BLOCKED stage=qa ref=review
finding STG-DEPENDENCY-BLOCKED stage=review ref=develop
finding STG-DEPENDENCY-BLOCKED stage=security ref=qa
coverage: g1-candidate
inputs: supplied
authority: a local pass is never authority; a signature proves possession of a key, not who typed
```

How to read it:

- `layer` lists the policy layers: here only the repository policy itself. A company with organization, domain or project standards names those files in the request's `parentPolicies`; they are printed first, and the repository policy may add requirements but never weaken one of theirs (`POL-LAYER-WEAKENED`).
- The change file and the declared deliverables are `change-record` paths: they set no tier. Any other file in the change's own directory gets normal risk treatment, and a path in another change's directory blocks (`CHG-FOREIGN-RECORD`).
- Four human gates have no approval (`GATE-APPROVALS-MISSING`). A stage whose dependency has a code of its own is blocked too (`STG-DEPENDENCY-BLOCKED`), so the auto gates wait for the human gates before them.
- No other finding: deliverable digests, sources, separation of duties, required checks (all `passed` for the head tree), adapter digest and the policy reference all hold.

`aip gate subject request.json` lists the subject digest of every gate, exactly what an approver signs, followed by the approval brief (`brief ...` rows): the effective risk and every changed path, each stage's persona, producer, deliverable digest and cited sources, the whole decision log (open items first), the required checks with their outcomes and every gate's approvals counted/required. Read it before you sign.

### Where the work stands: `change status`

```sh
../../aip change status --repo head --change chg-0042
```

`change status` evaluates a `design`-phase request built in memory (add `--subject subject.json --checks checks.json --policy trusted/.ai/standards/aip-governance.yaml` for the merge phase); `../../aip gate status request.json` prints the same rows for the request file. The command exits 0 because the event log is valid. Right after `result: blocked` comes `blocked-by GATE-APPROVALS-MISSING STG-DEPENDENCY-BLOCKED`, the blocking codes of the same verdict. It prints one `stage` row per stage, with the state, holder, `stale`, the returns count, the last event, the gate status and the proof of order. Below each `stage` row come the `next` rows: the events that would be legal next and who may issue them. The output ends with a `resume` block that lists actionable stages, open blocking questions and every human gate that still lacks approvals (here `resume approvals g-analysis 0/1`, `g-design`, `g-review` and `g-final`; a `design`-phase request lists only the gates evaluated in that phase). Here every stage is `submitted`, and the only legal next event on each stage is a `reopen` by its last submitter. `order=violated` on analysis and design means that no counted approval of those human gates was committed before the first code commit. This policy keeps `lifecycle.sequencing` at its default, `recorded`, so the value is reported and does not block. Under `strict` it would block with `LIF-ORDER-CODE-BEFORE-DESIGN`.

### Recording an event: `change <type>`

Agents and humans never write an event by hand. Suppose review found a missing test and returns develop:

```sh
R=agent:copilot-review-311:copilot
../../aip change claim --repo head --change chg-0042 --stage review --actor $R
```

The command checks the event as the next one in the log exactly as `gate event` does (`seq`, `prev`, for a submit the deliverable digest) and appends it to `change.yaml`. This claim is refused and nothing is written (exit 4):

```text
aip change claim: refused
finding LIF-EVENT-INVALID ref=13 detail=state:submitted
written: false
```

Review is already submitted. The `detail` names the broken rule (specification §2.7 lists every value), so `detail=not-holder`, `detail=dependency:design` or `detail=reason-required` tell you what to fix. The legal path is `change reopen --stage review --actor $R --reason "..."`, then `change claim`, then `change return --stage review --actor $R --target develop --reason "A test for empty orders is missing"`. After the return, develop, review, qa and security are `returned` and must be claimed and submitted again. Approvals given before the return no longer count, even when the reworked file has the same bytes. If a stage is returned more than `lifecycle.maxReturns` times (default 3), its gate becomes human at every tier.

Appending an event changes `change.yaml`, so approvals bound to the tree (`g-review`, `g-final`) must be given after the last event. Gates bound to a deliverable (`g-analysis`, `g-design`) bind only the events of their own stage (`events:<stage>`), so they stay valid while the other stages proceed.

The change record is new in this pull request (`change.yaml` has status `A` in `subject.json`). A pull request that reuses an already merged change record is blocked (`CHG-RECORD-NOT-NEW`): its analysis and design approvals bind no code and must not carry over.

## 5. Reach `pass` with a throwaway key (local only)

Do this in a scratch copy, never in the repository, and keep the key outside any repository (`change approve` refuses a key file inside `--repo`: `CHG-KEY-INSIDE-REPO`). The placeholder keys in the policy match no private key, so you first make `approver-one` yours. This is a demonstration: in a real company the security owner decides key custody, and the trusted policy changes only through its own governed change.

```sh
cp -r examples/g1-walkthrough /tmp/g1 && cd /tmp/g1
mkdir -p ~/aip-throwaway-keys
openssl genpkey -algorithm ed25519 -out ~/aip-throwaway-keys/approver-one.pem
PUB=$(openssl pkey -in ~/aip-throwaway-keys/approver-one.pem -pubout -outform DER | tail -c 32 | base64)
```

1. Put the public key into the trusted policy (the first placeholder belongs to `approver-one`, who holds every role), and keep the in-repository copy identical:

   ```sh
   sed -i '0,/publicKey: "A\{43\}="/s##publicKey: "'"$PUB"'"#' trusted/.ai/standards/aip-governance.yaml
   cp trusted/.ai/standards/aip-governance.yaml head/.ai/standards/aip-governance.yaml
   ```

2. The policy bytes changed, so its digest changed. Update the two references, or the gate reports `CHG-POLICY-STALE` and `ADP-STALE`:

   ```sh
   NEW=$(sha256sum trusted/.ai/standards/aip-governance.yaml | cut -d' ' -f1)
   OLD=3289d033f5ff376347667c5376c71bf2a906c91bf948b93933799e00ddeb2c51
   sed -i "s/$OLD/$NEW/" head/.ai/changes/chg-0042/change.yaml head/.github/copilot-instructions.md
   ```

3. Sign the four human gates with `change approve`. Every approval carries a `--reason` (1–500 characters, no control character): it is signed with the approval, so the decision stays traceable with its scope, identity, time, digests and rationale. The command recomputes the subject itself, prints the gate's subject digest and the approval brief (read it before you sign), refuses a key that is not the approver's trusted key, and writes `approvals/<gate>-<approver>.json`; it never prints key material. The deliverable-bound gates need no subject. The tree-bound gates (`g-review`, `g-final`) need the CI's subject and checks and the trusted policy:

   ```sh
   KEY="$HOME/aip-throwaway-keys/approver-one.pem"
   # Git Bash on Windows: aip.exe needs a Windows path here:  KEY=$(cygpath -m "$KEY")
   C="--repo head --change chg-0042 --approver approver-one --key $KEY --at 2026-12-09T12:00:00Z"
   WHY="Read the deliverables, the decision log and the diff"
   aip change approve $C --gate g-analysis --reason "$WHY"
   aip change approve $C --gate g-design --reason "$WHY"
   M="--subject subject.json --checks checks.json --policy trusted/.ai/standards/aip-governance.yaml"
   aip change approve $C --gate g-review --reason "$WHY" $M
   aip change approve $C --gate g-final --reason "$WHY" $M
   ```

   (`--at` is fixed here because the static `request.json` checks at `2026-12-09T12:30:00Z`; leave it out in a real change. `approval sign` with a sign request still works and prints the same document on stdout.)

4. Check again: `aip gate check request.json` exits 0 with `aip gate check: pass`, every gate `passed`, the four human gates `1/1`.

In this static example `subject.json` is fixed. In a real pipeline the approver hands the signed files to an existing contributor to the change, who commits them unchanged and pushes the commit. CI re-runs `make-subject.sh` and `make-checks.sh`. Adding only approval files matching `.ai/changes/<id>/approvals/<name>.json` changes `headCommit` and `headTree` but leaves `contentTree` unchanged, so that commit alone does not make the approvals stale. Anything else committed under `approvals/` blocks the change (`APR-ENTRY-INVALID`). Commit one more line of code and the tree-bound gates (`g-review`, `g-final`) fall back to `GATE-APPROVALS-MISSING` with `AUTH-STALE-SUBJECT` notices, while `g-analysis` and `g-design`, which bind their own and prerequisite deliverables plus their own events and decisions, stay approved if those inputs and the approval conditions still hold.

## What this example does not show

- Trust: `request.json`, `subject.json`, `checks.json` and `now` are caller-supplied. Only a trusted CI job that reads the policy from the protected branch and sets `now` from its own clock makes the verdict meaningful. A local pass is never authority.
- High risk (two approvers per gate, all gates human), risk overrides, policy edits and the negative cases: see the scenario tests in [`internal/e2e`](../../internal/e2e).
