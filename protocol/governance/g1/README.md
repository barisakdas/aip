# G1 — governed change gate (candidate vertical slice)

Date: 2026-12-09. **Status: Proposed candidate, implemented under the [owner instruction](../../../scripts/release/snapshot-scope.md#scope-6).** Not an Accepted contract, not Core conformance, not published.

G1 is the first end-to-end working slice of the governed layer: personas, risk, gates, human approval and one deterministic verdict at the acceptance boundary (merge). It is additive. It changes no Accepted ADR, no S6 catalog token and no P1 file. Where it differs from [P1](../../../scripts/release/snapshot-scope.md#scope-24) (fixed six-role enum, tenant/execution scope, artifact registry) the difference is deliberate and listed in §11.

## 1. Model

- **The acceptance boundary is merge.** `aip gate check` gives one verdict, `pass` or `blocked`, for one change. Who or what wrote the change (human, Claude, Codex, Copilot, Antigravity, anything) does not alter the rules.
- **Policy** is written by the company and read from a *trusted* location (the protected target branch), never from the change under review. In the layered pilot, separate preflight checks the proposed policy against pinned parents. The protected base remains authoritative.
- **Persona** is a contract in the policy: an extensible registry, not an enum. A human or an agent fills it.
- **Change record** lives in the repository under `.ai/changes/<changeId>/` and holds stage deliverables, the decision log and signed approvals.
- **Subject, check results and platform attestations** are supplied by the caller. They are authoritative only when the caller is a trusted CI job. Locally they are early feedback.
- **Every stage runs for every change.** Risk changes who operates a gate (machine or human) and which checks are required. It never removes a stage.

Trust statement the CLI must print: coverage `g1-candidate`, inputs `supplied`. A local pass is never authority.

## 2. Documents

All objects are closed (unknown field fails). Every document carries an exact `schemaVersion`. YAML (`.yaml`, `.yml`) is parsed with the existing safe subset of `internal/structural`; JSON (`.json`) with a strict bounded parser (duplicate keys rejected). Limits: the D3 limits (65,536 bytes per file, depth 16).

Common scalars: `id` = `^[a-z0-9][a-z0-9._-]{0,63}$`; `sha256` = 64 lowercase hex; `time` = RFC 3339 UTC with `Z`; `tier` = `low|medium|high`; `path` = repository-relative POSIX path, no empty/`.`/`..` segment, no leading `/`, no backslash.

Path patterns: segments separated by `/`; `*` matches within one segment; `**` as a whole segment matches zero or more segments; a pattern ending in `/` matches everything below that directory; no other metacharacter; case-sensitive.

### 2.1 Policy — `g1-policy-1`

```yaml
schemaVersion: g1-policy-1
policyId: acme-governance
revision: 3
personas:
  - id: architect
    title: Architect
    purpose: Impact analysis and design
    fills: [human, agent]            # who may fill it
    sources: [confluence-arch]       # context sources this persona may use
    tools: [repo-read]               # declarative tool ids
    escalatesTo: human               # a persona id or the literal "human"
sources:
  - id: confluence-arch
    system: confluence
    transport: mcp                   # mcp | adapter | manual
    access: read                     # read only in g1
    authorityClass: approved-standard  # mandatory-policy | approved-standard | reference | advisory
    mandatoryFor: [architect]        # personas that must cite it
checks:
  - id: unit-tests
stages:
  - id: design
    persona: architect
    dependsOn: [analysis]
    subject: deliverable             # deliverable | tree
    reviews: []                      # stage ids this stage independently reviews
    requiredChecks: {low: [], medium: [], high: []}
    gate:
      id: g-design
      mode: {low: auto, medium: human, high: human}
      approverRoles: [design-authority]
      minApprovals: {low: 1, medium: 1, high: 2}
finalGate:
  id: g-final
  approverRoles: [change-authority]
  minApprovals: {low: 1, medium: 1, high: 2}
risk:
  default: medium                    # medium | high
  rules:
    - id: auth-code
      tier: high
      paths: ["src/auth/", "**/migrations/**"]
    - id: docs
      tier: low
      paths: ["docs/"]
  overrideRoles: [risk-authority]
  policyOwnerRoles: [policy-owner]
protectedPaths: [".ai/standards/", ".github/workflows/"]
approvers:
  - id: ayse
    roles: [design-authority, change-authority]
    keys: [{keyId: k1, algorithm: ed25519, publicKey: "<base64 of 32 raw bytes>"}]
    platformIds: ["github:ayse"]     # at least one; compared with subject.actors (§6)
adapters:
  - path: AGENTS.md
approvalMaxAgeDays: 30               # optional, 1..365, default 30 (§6)
lifecycle:                           # optional (§2.7); every field optional
  maxReturns: 3                      # 1..20, default 3: a stage returned more often gets a human gate
  claimTtlHours: 72                  # 1..720, default 72: a claim older than this is stale
  sequencing: recorded               # recorded (default) | strict: proof of order blocks (§2.7)
```

**Protocol floors.** A policy that breaks one is invalid (`POL-FLOOR-*`); no company setting can remove them:

1. Unique ids; every reference resolves; the stage graph is acyclic; at least one stage.
2. `finalGate` exists, is always human, and `minApprovals` is at least 1 in every tier.
3. `risk.default` is `medium` or `high`.
4. Every stage with `subject: tree` and empty `reviews` (a producer of code) is reviewed by at least one other stage.
5. Every gate with a `human` mode in some tier has a non-empty `approverRoles`, and at least one approver holds one of them. The same holds for `finalGate`, `overrideRoles` and `policyOwnerRoles`.
6. The policy file itself and every adapter path are implicitly protected paths.
7. `minApprovals` never decreases from low to medium to high; a gate mode never goes from `human` at a lower tier to `auto` at a higher one.
8. Every approver has at least one `platformIds` entry (`POL-FLOOR-NO-PLATFORM-ID`), so separation of duties can compare it with `subject.actors`; a platform id belongs to one approver; a public key value appears only once across all approvers (`POL-FLOOR-DUPLICATE-KEY`), so one key never counts twice.

### 2.2 Change — `g1-change-1` (`.ai/changes/<changeId>/change.yaml`)

```yaml
schemaVersion: g1-change-1
changeId: chg-0001
title: Add order export
requester: {kind: human, id: mehmet}
policy: {policyId: acme-governance, revision: 3, sha256: "<policy file digest>"}
declaredRisk: low                    # optional, untrusted, can only raise
riskOverride: {tier: low, reason: "generated docs only"}   # optional, see §4
stages:
  - stage: design
    producer: {kind: agent, id: "session-41", tool: claude-code}   # kind human|agent; tool optional
    deliverable: {path: design.md, sha256: "<digest>"}             # path relative to the change directory
    sources: [{sourceId: confluence-arch, version: "v17", sha256: "<digest>"}]
    escalate: false
    createdAt: "2026-12-09T10:00:00Z"
decisions:
  - id: d1
    kind: blocking-question          # blocking-question | assumption | decision
    stage: design
    text: "Which export format?"
    status: answered                 # see the table below
    resolvedBy: {kind: human, id: mehmet}
    resolution: "CSV"
events:                              # required, 0..2000, append-only lifecycle log (§2.7)
  - seq: 1
    type: claim                      # claim | handoff | release | submit | return | reopen
    stage: design
    actor: {kind: agent, id: "session-41", tool: claude-code}
    at: "2026-12-09T09:30:00Z"
    prev: "0000000000000000000000000000000000000000000000000000000000000000"
  - seq: 2
    type: submit
    stage: design
    actor: {kind: agent, id: "session-41", tool: claude-code}
    at: "2026-12-09T10:00:00Z"
    deliverableSha256: "<digest>"    # required for submit, forbidden otherwise
    prev: "<SHA-256 of event 1's canonical line>"
```

Event fields: `seq`, `type`, `stage`, `actor` (`kind`, `id`, optional `tool`), `at` (UTC, `Z`), `prev` are required; `to` (an actor) only and always on `handoff`; `target` (a stage id) only and always on `return`; `reason` (the approval `reason` rules, §2.3) is required on `handoff`, `release`, `return` and `reopen` and optional otherwise; `deliverableSha256` only and always on `submit`. The schema enforces the required fields per type; the engine enforces the rest (§2.7).

One entry per stage at most. Deliverable files and `approvals/<name>.json` live inside the change directory; a deliverable path may not leave it.

Decision statuses depend on the kind; any other combination is invalid input (`SCHEMA-INVALID`, and `IN-CHANGE-INVALID` in the engine):

| `kind` | allowed `status` |
|---|---|
| `blocking-question` | `open`, `answered` |
| `assumption` | `open`, `accepted`, `rejected` |
| `decision` | `accepted` |

Every status, `resolvedBy` and `resolution` is written by the author of the change: they are records, not authenticated facts. A blocking question can therefore never be closed by its status alone: any blocking question, open or answered, makes its stage's gate human (§5 step 7), and that gate's subject binds the decisions naming the stage (`decisions:<stageId>`, §3). What makes an answer binding is the human approval of that gate; editing the answer afterwards makes the approval stale.

### 2.3 Approval — `g1-approval-1` (`approvals/<name>.json`)

```json
{"schemaVersion":"g1-approval-1","changeId":"chg-0001","gateId":"g-design","decision":"approve",
 "subjectDigest":"<sha256>","policyDigest":"<sha256>","approverId":"ayse","keyId":"k1",
 "issuedAt":"2026-12-09T11:00:00Z","expiresAt":"2026-12-16T11:00:00Z",
 "reason":"Design matches the agreed scope; CSV per d1","signature":"<base64>"}
```

`reason` (required) is the approver's rationale: 1 to 500 characters (code points), no control character (U+0000–U+001F, U+007F–U+009F). A `reject` carries a reason like any approval. With the scope (`changeId`, `gateId`), identity (`approverId`, `keyId`), time (`issuedAt`, `expiresAt`) and artifact digests (`subjectDigest`, `policyDigest`) it makes an authorized human decision traceable.

Signed message, exact bytes: the ASCII text `AIP-G1-APPROVAL` followed by one `0x00` byte, then these eleven values each followed by `\n`, in this order: `schemaVersion`, `changeId`, `gateId`, `decision`, `subjectDigest`, `policyDigest`, `approverId`, `keyId`, `issuedAt`, `expiresAt`, `reason`. No accepted value can contain `\n` or `0x00`, so the eleven lines are unambiguous. Signature is Ed25519 (standard library). No JSON canonicalization is involved. The domain string stays `AIP-G1-APPROVAL`: a signature over the earlier ten-line candidate statement never verifies as an eleven-line one, because an accepted statement has exactly eleven line ends.

The reserved gate id `risk-override` carries an approval of a risk override (§4).

In `merge` phase every entry of the change's `approvals/` directory must be a regular file named `^[a-z0-9][a-z0-9._-]{0,63}\.json$`, at most 4,096 bytes, that parses strictly, validates against `g1-approval-1` and carries this change's `changeId`. Anything else (a subdirectory, another name or extension, a link, an oversized, malformed or schema-invalid file, an approval of another change) is the blocking input finding `APR-ENTRY-INVALID`, whose `ref` is the entry name with every byte outside `[A-Za-z0-9._-]` percent-encoded. A schema-valid approval of this change whose signature, approver, key or window fails is a notice (§6), as before. In `design` phase only `*.json` entries are read and a malformed one is a notice (`AUTH-MALFORMED-FIELD`).

### 2.4 Caller-supplied inputs

```json
{"schemaVersion":"g1-subject-1","baseCommit":"<40 hex>","headCommit":"<40 hex>","headTree":"<40 hex>",
 "contentTree":"<40 hex>","dirty":false,"changedPaths":[{"status":"M","path":"src/auth/login.go"}],
 "actors":["github:mehmet","github:ci-bot"],
 "commits":[{"commit":"<40 hex>","changedPaths":[{"status":"A","path":".ai/changes/chg-0001/design.md"}]},
            {"commit":"<headCommit>","changedPaths":[{"status":"M","path":"src/auth/login.go"}]}]}
{"schemaVersion":"g1-checks-1","headTree":"<40 hex>","results":[{"checkId":"unit-tests","outcome":"passed"}]}
{"schemaVersion":"g1-attestations-1","source":"github-pull-request-reviews",
 "entries":[{"platformId":"github:ayse","changeId":"chg-0001","gateId":"g-final","decision":"approve",
             "subjectDigest":"<sha256>","policyDigest":"<sha256>","issuedAt":"2026-12-09T12:00:00Z",
             "reason":"Reviewed in the pull request"}]}
```

`status` is one of `A M D R T`; `changedPaths` holds at most 20,000 entries (the subject file may be 8 MiB). `commits` (required, 1 to 2,000 entries, oldest first) is the pull request's commit list as the CI reports it (`git log --reverse --name-status base..head`): each entry's `commit` id and the paths that commit changed, at most 20,000 per commit. The last entry's `commit` must equal `headCommit`, otherwise `IN-SUBJECT-INVALID` (`ref` `commits`). The verifier uses the supplied commit list only for the proof of order (§2.7). For a rename the caller lists the old path as `D` and the new path as `A` or `R`, so a file moved out of a protected directory is still seen. `contentTree` is the git tree id of the head commit with only the files matching `.ai/changes/<one segment>/approvals/<name>.json` removed (direct children of an `approvals/` directory, regular files); everything else, including any other file or subdirectory under `approvals/`, stays in the tree. Committing an approval changes `headCommit` and `headTree` but not `contentTree`.

**Merge actor evidence.** Trusted CI MUST supply `actors` with 1 to 256 unique `platformId` values matching the `platformIds` pattern, including the authenticated pull request owner and every authenticated pusher in the reviewed history. For every commit in the exact `base..head` set, CI MUST also include both accounts the platform maps to the author and committer fields. These mappings MUST only add exclusions and MUST NOT remove or replace an identity. CI MUST stop the merge gate if the history, commit coverage or a required identity is missing, incomplete, ambiguous or unmapped. A deployment profile unable to meet these requirements MUST NOT claim conformance.

The verifier compares the supplied set with approver IDs (§6). It cannot establish completeness or human authorship. Commit metadata can be forged, `Co-authored-by` trailers are outside the required mappings, and collusion can conceal authorship.

`checks.headTree` must still equal `headTree` (`CHK-STALE`). Check outcomes are `passed|failed|skipped|not_run|unknown`; only `passed` satisfies a required check ([ADR-020](https://github.com/barisakdas/aip/blob/ff78b04f2e2ad9de29549f66255af7e438c7f9b4/docs/adrs/AIP-ADR-020.md): no waiver). Check claims written inside the repository are never read ([ADR-018](https://github.com/barisakdas/aip/blob/ff78b04f2e2ad9de29549f66255af7e438c7f9b4/docs/adrs/AIP-ADR-018.md) §1). Every attestation entry carries a `reason` with the same rules as the approval's (§2.3); the platform review supplies it. GitHub platform IDs are compared without case.

### 2.5 Request — `g1-request-1`

The CLI takes one request file, like `resume check` takes one snapshot:

```json
{"schemaVersion":"g1-request-1","phase":"merge","now":"2026-12-09T12:30:00Z",
 "policy":"trusted/.ai/standards/aip-governance.yaml","policyPath":".ai/standards/aip-governance.yaml","repoRoot":"head",
 "change":"head/.ai/changes/chg-0001","subject":"subject.json","checks":"checks.json","attestations":"attestations.json",
 "parentPolicies":["org/aip-organization.yaml","domain/aip-payments.yaml"]}
```

`parentPolicies` is optional: 0 to 8 unique paths to trusted `g1-policy-1` files, most general first (organization, then domain, then project). The `policy` the request names is the effective (repository) policy and stays the only one evaluated; the parents are compared with it (§2.6). In `merge` phase every parent must also resolve outside `repoRoot` (`IN-POLICY-UNTRUSTED`, `path` `/parentPolicies/<n>`). A parent's loading findings name it `policy-layer:<n>` (0-based).

Relative paths resolve against the directory of the request file. `phase` is `design` or `merge`. `subject` and `checks` are required for `merge` and forbidden for `design`. `attestations` is optional. `repoRoot` is the checkout the adapters are read from. `policyPath` is the repository-relative `path` of the policy file (the trusted copy lives outside `repoRoot`, but floor 6 protects its in-repository path); it is required for `merge` and optional for `design`, where the policy file's base name stands in. The change directory's name must equal `changeId` (`IN-CHANGE-ID-MISMATCH`); in `merge` phase it must lie inside `repoRoot` (`IN-CHANGE-OUTSIDE-REPO`); in both phases it must be exactly `.ai/changes/<changeId>` relative to `repoRoot`, with every link resolved (`IN-CHANGE-LOCATION`). In `merge` phase the `policy` file must resolve outside `repoRoot` (`IN-POLICY-UNTRUSTED`): the trusted policy never comes from the change's own checkout.

### 2.6 Layers

Organization, domain, project and repository standards are explicit policy layers. The request's `parentPolicies` lists the higher layers, most general first; the `policy` is the effective (repository) policy, the only one evaluated. A lower layer may add requirements, never remove or weaken one of a higher layer: `govern.CheckLayers(parent, effective)` runs for every parent, right after the floors, and any weakening is the blocking finding `POL-LAYER-WEAKENED` with `ref` `layer:<n>/<element>` (`n` the 0-based parent index). Like a floor it stops evaluation: no gate is evaluated and `gate subject` computes no subject.

Parents must be schema-valid `g1-policy-1` documents with valid keys; the floors apply to the effective policy only, so an organization layer may, for example, declare no approvers. The effective policy does **not** weaken a parent when every row holds (`⊆` subset, `⊇` superset; "child" is the effective policy):

| Parent element | Child must have | `ref` element on failure |
|---|---|---|
| persona `p` | persona `p`; `fills` ⊆ parent's; every child source that the parent declares is in the parent persona's `sources` (a source the parent does not know is allowed) | `persona:<p>`, `persona:<p>.fills`, `persona:<p>.sources` |
| source `s` | source `s` with the same `system`, `transport`, `access`, `authorityClass`; `mandatoryFor` ⊇ parent's | `source:<s>`, `source:<s>.mandatoryFor` |
| check `c` | check `c` | `check:<c>` |
| stage `x` | stage `x` with the same `persona` and `subject`; `dependsOn` ⊇; `reviews` ⊇; `requiredChecks[tier]` ⊇ per tier | `stage:<x>`, `stage:<x>.persona`, `.subject`, `.dependsOn`, `.reviews`, `.requiredChecks.<tier>` |
| stage gate | per tier: `human` stays `human`; `minApprovals[tier]` ≥ parent's; `approverRoles` ⊆ parent's (a parent gate naming no role leaves the roles to the child) | `stage:<x>.gate.mode.<tier>`, `.gate.minApprovals.<tier>`, `.gate.approverRoles` |
| `finalGate` | `minApprovals[tier]` ≥ parent's; `approverRoles` ⊆ parent's (same proviso) | `finalGate.minApprovals.<tier>`, `finalGate.approverRoles` |
| `risk.default` | rank ≥ parent's | `risk.default` |
| risk rule `r` | rule `r`; `tier` ≥ parent's; `paths` ⊇ parent's | `rule:<r>`, `rule:<r>.tier`, `rule:<r>.paths` |
| (a child rule the parent does not have) | its `tier` ≥ parent's `risk.default` | `rule:<r>.tier` |
| `protectedPaths` | every parent pattern, literally | `protectedPaths:<pattern>` |
| `overrideRoles`, `policyOwnerRoles` | ⊆ parent's (an empty parent list does not constrain) | `risk.overrideRoles`, `risk.policyOwnerRoles` |
| `approvalMaxAgeDays` (effective value, default 30) | ≤ parent's | `approvalMaxAgeDays` |
| `lifecycle.maxReturns`, `lifecycle.claimTtlHours` (effective values, defaults 3 and 72) | ≤ parent's | `lifecycle.maxReturns`, `lifecycle.claimTtlHours` |
| `lifecycle.sequencing` `strict` | `strict` | `lifecycle.sequencing` |
| adapter path | the same path | `adapter:<path>` |
| approvers (only when the parent declares at least one) | every child approver holding a role that any parent role list names is a parent approver with the same id, the same key set, the same `platformIds`, and holds each such role in the parent too | `approver:<id>` |

The child may add personas, sources, checks, stages, rules, protected paths and approvers with roles no parent names. The result lists `policyLayers` (§7) and the final gate subject binds every parent digest (§3), so a final approval is tied to the layer set.

### 2.7 Lifecycle

The change record's `events` list records who worked on each stage, and in what order. It is append-only: agents and humans add an event with `aip change <type>` (§8.1), which checks and appends it, or check it with `aip gate event` (§8) and append it themselves; nobody rewrites an earlier one. This is a candidate G1 mechanism inside the candidate `gate` and `change` namespaces. It is not the Core lifecycle: the top-level Core commands `claim`, `transition`, `handoff`, `status` and `next` stay reserved and unavailable.

**Chain.** Event `n` (1-based) has `seq` = `n`. Its `prev` is the SHA-256 of the canonical line of event `n-1`, or 64 zeros for the first event. The canonical line is the ASCII text `AIP-G1-EVENT` and one LF, then these fourteen values joined by single TAB bytes, then one LF: `seq` (decimal), `type`, `stage`, `actor.kind`, `actor.id`, `actor.tool`, `at`, `to.kind`, `to.id`, `to.tool`, `target`, `reason`, `deliverableSha256`, `prev`. An absent value is the empty string. No accepted value contains a TAB or an LF. Editing, inserting, removing or reordering an earlier event therefore breaks the chain at that point.

**States.** Every policy stage starts `pending`. The states are `pending`, `claimed`, `submitted` and `returned`.

| Event | Legal when | Effect |
|---|---|---|
| `claim` | the stage is `pending` or `returned` and every `dependsOn` stage is `submitted`; or the stage is `claimed`, the actor is not the holder and `at` is strictly later than the claim time plus `claimTtlHours` (takeover of a stale claim) | `claimed`, the actor holds it, claim time = `at` |
| `handoff` | the actor holds the stage and `to` is another actor | `to` holds it, claim time = `at` |
| `release` | the actor holds the stage | back to the state before the claim, no holder |
| `submit` | the actor holds the stage | `submitted`, no holder; the event is the stage's latest submit |
| `return` | the actor holds the stage, and `target` is `submitted`, is not the stage itself and is in the stage's transitive `dependsOn` or its `reviews` | `target`, every stage that transitively depends on it and the returning stage become `returned` (a `pending` one stays `pending`), with no holder; the target's returns count rises by one |
| `reopen` | the stage is `submitted` and the actor is its latest submitter | the stage and every stage that transitively depends on it become `returned` (a `pending` one stays `pending`); this is voluntary rework, not a return |

Every event must also satisfy these rules: `stage` (and `target`) name policy stages; actors carry the change record's actor pattern; `at` is no earlier than the previous event's `at` and no later than `now` plus 5 minutes; and the fields required or forbidden for the type are as listed in §2.2. A stage may be held by one actor at a time. One actor may hold several stages. The holder is compared by `actor.id`.

**Persona and independence on events.** The persona rule (§5 step 7) applies to the actor of every `claim` and `submit` (`PER-FILL-NOT-ALLOWED`). Independence applies to every submitter. Whoever submits a stage differs from every actor who ever submitted a stage in its `reviews`, and the reverse also holds (`SOD-REVIEWER-IS-AUTHOR`). The whole log counts as one cycle, so a session that submitted develop, reopened it and handed it over still may not review it. These findings have the same shape as the stage-entry findings and merge with them.

**Invalid log.** The first event that breaks a rule is `LIF-EVENT-INVALID` with `ref` = its 1-based position and `detail` = the rule it broke. Replay stops there: no stage state, no `LIF-STAGE-NOT-SUBMITTED` and no `LIF-SUBMIT-MISMATCH` is derived from an invalid log, and the gate is blocked.

The `detail` values form a closed set. The checks run in table order, except that the presence check of `to`, `target` and `deliverableSha256` (`field-required:`/`field-forbidden:`) runs just before that field's own check (`to`, `target-unknown`, `digest-format`); the first check that fails names the detail. The rows from `dependency:` on are the transition rules and run only on an event whose fields pass:

| `detail` | The event |
|---|---|
| `log-too-long` | lies beyond the 2,000-event bound (`ref` = 2001; the input check normally refuses such a log first) |
| `seq` | has a `seq` other than its position |
| `prev` | has a `prev` other than the digest of the previous event's canonical line (an earlier event was edited, removed or reordered) |
| `type` | has an unknown `type` |
| `stage-unknown` | names a `stage` that is not a policy stage |
| `actor` | has an `actor` that does not match the actor pattern |
| `time-format` | has an `at` that is not an RFC 3339 UTC time ending in `Z` |
| `time-order` | has an `at` earlier than the previous event's |
| `time-future` | has an `at` later than `now` plus 5 minutes |
| `field-required:<field>`, `field-forbidden:<field>` | lacks a field its type requires, or carries one its type forbids; `<field>` is `to`, `target` or `deliverableSha256` (and `deliverable` for the event request of `gate event`) |
| `to` | has a `to` that does not match the actor pattern |
| `target-unknown` | names a `target` that is not a policy stage |
| `digest-format` | has a `deliverableSha256` that is not 64 lowercase hex characters |
| `reason-invalid` | has a `reason` that is longer than 500 characters or holds a control character |
| `reason-required` | is a `handoff`, `release`, `return` or `reopen` without a `reason` |
| `dependency:<stageId>` | claims a stage whose `dependsOn` stage `<stageId>` is not `submitted` (the first in `dependsOn` order) |
| `state:<state>` | is not legal in the stage's current state: a claim of a `submitted` stage or by the current holder (`state:claimed`), a handoff, release, submit or return on a stage that is not `claimed`, a reopen of a stage that is not `submitted` |
| `claim-not-stale` | takes over a claim of another actor at or before the TTL boundary |
| `not-holder` | is a handoff, release, submit or return by an actor who does not hold the claimed stage |
| `handoff-to-self` | hands the stage to its holder |
| `target-not-upstream` | returns to the stage itself or to a stage outside its transitive `dependsOn` and its `reviews` |
| `target-not-submitted` | returns to a stage that is not `submitted` |
| `not-last-submitter` | reopens a stage it did not submit last |

**Submit and stage entry.** For every evaluated stage whose latest submit exists, the stage entry's `producer` (`kind` and `id`) and `deliverable.sha256` equal that submit's actor and `deliverableSha256`, otherwise `LIF-SUBMIT-MISMATCH` (`stage`). The stage entry stays the record the gates evaluate. The event proves who submitted it and when.

**Merge and design.** In `merge` phase every policy stage must be `submitted` (`LIF-STAGE-NOT-SUBMITTED`, `stage`). A returned, claimed, pending or released stage blocks the merge. In `design` phase this applies only to the stages evaluated in that phase.

**Returns.** A stage returned more than `lifecycle.maxReturns` times has a `human` gate at every tier: the gate needs its `minApprovals[tier]` (at least one) from its `approverRoles`. The gate result lists the count (`returns`, §7).

**Rework makes approvals stale.** Every stage gate binds `events:<stageId>` (§3). That value covers the events concerning the stage: events on the stage itself, returns whose target it is or depends on, and reopens of it or of a stage it depends on. A return or reopen therefore changes the subject of every affected gate. An approval given before it no longer counts (`AUTH-STALE-SUBJECT`), even when the reworked deliverable has the same bytes. A gate the return did not reach keeps its approvals.

**Stale claims.** A claim is stale when `now` is later than its claim time plus `claimTtlHours`. Another actor may take a stale claim over with a `claim`. Before the TTL boundary, or at it, the takeover is illegal.

**Proof of order (merge phase).** The rule covers every code-producing stage (`subject: tree`, empty `reviews`) and every `subject: deliverable` stage D in that stage's transitive `dependsOn`. Let the first code commit be the first entry of `subject.commits` that changes a path that is not a change-record path (§4 step 0). That commit must come strictly after the first commit that adds or modifies D's deliverable file. When D's gate is `human`, it must also come strictly after the last write to a valid signed approval file from each member of a quorum of distinct eligible approvers (the effective tier's required count, at least one). Extra late approvals do not invalidate an already-proven quorum. Each such D gets the order `ok` or `violated`; every other stage gets `not-applicable`, and so does every stage in `design` phase. A change without a code commit is `ok`. With `lifecycle.sequencing: strict` a violation is the blocking finding `LIF-ORDER-CODE-BEFORE-DESIGN` (`stage` = D). With `recorded` (the default) the order is only shown, in `gate status` and in the brief (`order: ok|violated|not-applicable`). It never changes a gate status.

**Limit of the event log.** The log is part of the change record, so whoever writes the pull request writes it. Event actors and times are declared, not authenticated: the gate proves that the log is internally consistent, unedited since the approvals that bind it, and consistent with the stage entries; it does not prove who typed an event or when. Within the change record, only a signed approval whose signature verifies against the approver’s key in the trusted policy provides evidence of the approver’s identity (§6). It proves possession of the key. It cannot establish who typed an event. Trusted CI supplies platform attestations separately, outside the change record. CI authenticates the PR owner and pushers separately from the additional exclusions in §2.4.

**Limit of the proof of order.** An attested approval comes from the platform, not from a commit, so it cannot be placed in commit order. A valid attestation can count toward approval of the gate but supplies no commit-order evidence. If there are too few distinct signed approvers with early commit evidence, the order is reported as violated and strict mode blocks. The commit list is supplied by the CI (§2.4) like every other subject field, and the event times are written by the actors. Neither is proof of the wall-clock order in which work was done.

## 3. Digests

- `policyDigest` = SHA-256 of the exact policy file bytes.
- A deliverable digest = SHA-256 of the exact file bytes.
- `decisionsDigest` = SHA-256 of `AIP-G1-DECISIONS\n` then, for each decision sorted by `id`: `id \t kind \t stage \t status \t sha256(text) \t sha256(resolution or empty)` and `\n`.
- `subjectDigest(gate)` = SHA-256 of `AIP-G1-SUBJECT\n` + `changeId\n` + `gateId\n` + the bound items, each `key \t value \n`, sorted by key (byte order):
  - a stage gate binds `deliverable:<stageId>` for its own stage and every transitive `dependsOn` stage, and `events:<stageId>` for its own stage; when the stage has `subject: tree` it also binds `base` and `tree`; when at least one decision names the stage it also binds `decisions:<stageId>`, the `decisionsDigest` framing over exactly the decisions whose `stage` is that stage;
  - the final gate binds every stage deliverable, `base`, `tree`, `decisions`, `risk` (the effective tier), `policy` and, per parent policy layer (§2.6), `layer:<n>` = the SHA-256 of that parent's file bytes (`n` its 0-based index in `parentPolicies`);
  - `risk-override` binds `tier`, `reason-sha256`, `base`, `tree`.
- `base` is `subject.baseCommit`; `tree` is `subject.contentTree`. No subject binds `headCommit` or `headTree`, which change when the approval itself is committed.
- Every separator written `\t` above is exactly one TAB byte (0x09) with no surrounding spaces; every line ends with one LF.
- `deliverable:<stageId>` binds the digest of the actual file bytes as read, not the `sha256` the change record claims.
- Every digest is over raw bytes: the gate never normalizes line endings or encodings. A repository must therefore pin the line endings of every governed file (policy, adapters, change records, deliverables), for example with `.gitattributes`, so that a Windows checkout with `core.autocrlf` yields the same bytes, and digests, as the CI.
- An event digest is the SHA-256 of the event's canonical line (§2.7). `events:<stageId>` is the SHA-256 of `AIP-G1-EVENTS\n` + `stageId\n`, followed by one line per event concerning the stage (§2.7, in log order), each line being that event's digest and `\n`. Appending an event for another stage leaves the value unchanged. Appending a claim, submit, return or reopen that concerns the stage changes it.

Consequence: a design approval stays valid while code changes; any approval bound to the tree becomes stale when the content tree changes (committing approvals alone does not change it, but appending an event changes the change file and so the tree); a changed deliverable invalidates its own gate and every dependent gate; a changed, added or removed decision invalidates the gate of the stage it names and the final gate; a return or reopen invalidates the gate of every stage it reaches (§2.7).

## 4. Risk

Effective tier, computed in `merge` phase from the supplied `changedPaths`:

0. Only these changed paths of the change directory `.ai/changes/<changeId>/` are change-record paths: `change.yaml`, `change.yml` or `change.json`; the declared deliverable paths of this change; and `approvals/<name>.json` directly in it. A change-record path sets no tier and is listed in `risk.paths` with `"changeRecord": true`, an empty tier and no rules, so writing deliverables and approvals does not by itself raise the tier. Every other path in the change directory (code, scripts, nested files under `approvals/`) gets normal risk treatment (rules, default tier, protected paths). A changed path in another change's directory (`.ai/changes/<other>/…`) is the blocking finding `CHG-FOREIGN-RECORD` and also gets normal risk treatment: one pull request carries one change record, which also stops approvals smuggled into another change's directory. A change-record path that is also protected (step 3) is not excluded.
1. Per path: the highest tier of all matching rules; a path matching no rule takes `risk.default`.
2. The change takes the highest path tier. No changed path, or only change-record paths, means `risk.default`.
3. A path under `protectedPaths` (or floor 6) forces `high` and sets `policyChange`.
4. `declaredRisk` can raise the result, never lower it.
5. `riskOverride` can lower the result only when every changed path either matched no rule or matched rules at or below the override tier, and `policyChange` is false. It needs one valid approval on gate `risk-override` from an approver holding an `overrideRoles` role. Otherwise `RISK-OVERRIDE-REFUSED` or `RISK-OVERRIDE-UNAUTHORIZED`, and the computed tier stands.

In `design` phase there is no diff: the tier is the higher of `declaredRisk` and `risk.default`. A design-phase result is never a merge verdict: it is early feedback, computed without `actors` (§6).

The output lists, per changed path, the rule ids that set its tier.

## 5. Evaluation

Order is fixed. Every finding is a reason code; codes are reported sorted and unique. Any code in `codes`/`findings` means `blocked`: those are the blocking findings. `notices` lists approvals that did not count (`AUTH-*`, `SOD-APPROVER-IS-AUTHOR`, `SOD-APPROVER-IS-PRODUCER`); a notice blocks only through the gate it failed to satisfy (`GATE-APPROVALS-MISSING`, or `RISK-OVERRIDE-UNAUTHORIZED`).

1. Parse and schema-validate every supplied document, including (merge phase) every entry of the change's `approvals/` directory (`APR-ENTRY-INVALID`, §2.3), the change location (`IN-CHANGE-LOCATION`) and the policy location (`IN-POLICY-UNTRUSTED`, §2.5). On any failure report those codes and stop: no semantic rule runs on invalid input (R5-02).
2. Policy floors, then layers: the effective policy weakens no parent (`POL-LAYER-WEAKENED`, §2.6). On any finding stop.
3. `change.policy.sha256` equals the actual `policyDigest`; `policyId` and `revision` match. Else `CHG-POLICY-STALE`. The actual digest is that of the trusted policy, the one that judges the change, also in a pull request that changes the policy: its record pins the base policy, not the new one (the new one judges the pull requests after the merge). The `change` commands read the repository copy by default, which in such a pull request is the new policy; there they need `--policy <a copy of the base policy>` (for example `git show origin/main:.ai/standards/aip-governance.yaml`, kept outside the repository).
4. Merge phase: `subject.dirty` is false (`SUBJ-DIRTY`); `checks.headTree` equals `subject.headTree` (`CHK-STALE`); the change directory is inside `repoRoot`; the change adds its own change record: `subject.changedPaths` lists a change file of this change (`.ai/changes/<changeId>/change.yaml`, `.yml` or `.json`) with status `A` and none of those names with another status, else `CHG-RECORD-NOT-NEW` (`path` = the change directory). One change record belongs to exactly one pull request: deliverable-only gates (analysis, design) bind no tree, so a reused, already merged record would otherwise carry its old approvals over to new code.
5. Risk (§4), including `CHG-FOREIGN-RECORD`.
6. Decisions: an `open` blocking question gives `DEC-BLOCKING-OPEN`; a `rejected` assumption gives `DEC-ASSUMPTION-REJECTED`; in merge phase an `open` assumption gives `DEC-ASSUMPTION-OPEN`. (A blocking question cannot be `accepted` or `rejected`, §2.2.)

   6a. Lifecycle (§2.7): replay the event log. The first illegal event gives `LIF-EVENT-INVALID` (`ref` = its position, `detail` = the rule, §2.7) and no further lifecycle rule runs. Otherwise:
   - the persona and independence findings of the events whose stage is evaluated in this phase;
   - `LIF-STAGE-NOT-SUBMITTED` for every evaluated stage that is not `submitted`;
   - `LIF-SUBMIT-MISMATCH` for every evaluated stage whose entry differs from its latest submit.

   The returns count of each stage feeds step 7, and the proof of order runs after step 8 (`LIF-ORDER-CODE-BEFORE-DESIGN`, only with `sequencing: strict`).
7. Each policy stage, in dependency order. In `design` phase only `subject: deliverable` stages are evaluated; in `merge` phase all are.
   - The change has an entry (`STG-MISSING`); the file exists inside the change directory and its digest matches (`STG-DELIVERABLE-MISSING`, `STG-DIGEST-MISMATCH`); every `dependsOn` stage has no code of its own (`STG-DEPENDENCY-BLOCKED`).
   - `producer.kind` is in the persona's `fills` (`PER-FILL-NOT-ALLOWED`).
   - Every cited source is in the persona's `sources` (`SRC-NOT-ALLOWED`); every source with the persona in `mandatoryFor` is cited (`SRC-MANDATORY-MISSING`).
   - Independence: the producer id differs from the producer id of every stage in `reviews` (`SOD-REVIEWER-IS-AUTHOR`).
   - Merge phase: every `requiredChecks[tier]` id has outcome `passed` (`CHK-MISSING`, `CHK-NOT-PASSED`).
   - Gate mode is `human` when the policy says so for the tier, or `escalate` is true, or any blocking question (open or answered) names the stage, or the stage was returned more than `lifecycle.maxReturns` times (§2.7). Otherwise `auto`, and the gate passes when the stage has no code.
   - A human gate needs `minApprovals[tier]` distinct approvers (§6). Else `GATE-APPROVALS-MISSING`. A valid current `reject` gives `GATE-REJECTED`.
8. Final gate (merge phase only): always human; same counting. With `policyChange`, at least one approver must also hold a `policyOwnerRoles` role (`GATE-POLICY-OWNER-MISSING`).
9. Adapters (merge phase): every `adapters[].path` that exists under `repoRoot` must contain a line `aip-policy-digest: <digest>` (`ADP-STALE`). A missing adapter file is not a finding. `<digest>` is the `policyDigest` of the trusted policy, except in a pull request that changes the policy itself: when `subject.changedPaths` lists `policyPath` with a status other than `D` and `repoRoot` holds a file at `policyPath`, `<digest>` is the SHA-256 of that head file's bytes, and an `ADP-STALE` finding then carries `detail` `head-policy`. Rationale: the adapters are instructions for the agents working on the repository after the merge, when the head policy has become the trusted one; a pull request that changes the policy is already `high` with `policyChange` and needs a policy owner on the final gate (step 8), whose approval binds the tree with both the policy and the adapters, and it is still judged by the trusted (base) policy. The head file is untrusted input used only as bytes to hash: it is never parsed and never decides anything but which digest the adapters must carry. A pull request that does not touch `policyPath`, deletes it, or whose `repoRoot` has no file there (a policy kept outside the repository) is compared with the trusted digest, as before. A head policy file that cannot be read (a link, too large) fails closed: every adapter is `ADP-STALE`.

## 6. Authority

One verifier (the IC-07 verifier interface of [ADR-019](https://github.com/barisakdas/aip/blob/ff78b04f2e2ad9de29549f66255af7e438c7f9b4/docs/adrs/AIP-ADR-019.md) §5). It accepts two sources and nothing else:

- **signed**: `approvals/*.json` whose Ed25519 signature verifies against a key of that approver in the trusted policy;
- **attested**: entries of the supplied attestations file whose `platformId` maps to an approver in the trusted policy.

An approval counts for a gate only when all hold: known approver (`AUTH-UNKNOWN-APPROVER`, `AUTH-UNKNOWN-KEY`); valid signature for signed ones (`AUTH-BAD-SIGNATURE`); `changeId` and `gateId` match (`AUTH-WRONG-CHANGE`); for signed ones `expiresAt - issuedAt` is at most `approvalMaxAgeDays` days (default 30; `AUTH-WINDOW-TOO-LONG`); `issuedAt <= now < expiresAt` for signed ones and `issuedAt <= now <= issuedAt + approvalMaxAgeDays` for attested ones (`AUTH-NOT-YET-VALID`, `AUTH-EXPIRED`); `subjectDigest` equals the computed one (`AUTH-STALE-SUBJECT`); `policyDigest` equals the actual one (`AUTH-STALE-POLICY`); the approver holds one of the gate's roles (`AUTH-ROLE-MISSING`); in `merge` phase no `platformIds` entry of the approver is in `subject.actors` (`SOD-APPROVER-IS-AUTHOR`, on every gate of the change: stage gates, final gate and `risk-override`); the approver id differs from the producer id of every stage bound to the gate (`SOD-APPROVER-IS-PRODUCER`). `approval sign` refuses to create a statement whose window exceeds `approvalMaxAgeDays`.

Separation of duties has two layers. The binding exclusion set is `subject.actors` as supplied under §2.4. Floor 8 ensures each approver can be compared against that set. Producer IDs are declarations. Membership in the exclusion set does not prove authorship. The producer-id checks (`SOD-APPROVER-IS-PRODUCER`, `SOD-REVIEWER-IS-AUTHOR`) remain as an additional, weaker layer that catches honest mistakes but not a false declaration. A `design`-phase request has no subject and so no `actors`: its result is early feedback only, and every approval of a deliverable gate is checked against `actors` again at merge.

A rejected approval is reported with its code and does not count; it blocks only through `GATE-APPROVALS-MISSING`. Approvers are humans by definition: no agent identity can be registered, and an approval file without a valid signature never counts, whoever wrote it ([ADR-019](https://github.com/barisakdas/aip/blob/ff78b04f2e2ad9de29549f66255af7e438c7f9b4/docs/adrs/AIP-ADR-019.md) §1, [ADR-023](https://github.com/barisakdas/aip/blob/ff78b04f2e2ad9de29549f66255af7e438c7f9b4/docs/adrs/AIP-ADR-023.md)).

A signed `reject` in the head is advisory: it blocks (`GATE-REJECTED`) only while its file stays in the head, and the author can delete it. A durable rejection must come through the CI-supplied attestations, which the author does not control and which the engine honours the same way (an attested `reject` gives `GATE-REJECTED` even when enough approvals are present).

Known limit, to be stated in output and docs: a signature proves possession of a key, not who typed. Key custody, the choice between signed and attested approvals in production and trust bootstrap are owner/security-owner decisions (H-B, H5).

## 7. Output

```json
{"result":"blocked","phase":"merge","coverage":"g1-candidate","inputs":"supplied",
 "changeId":"chg-0001","policyDigest":"<sha256>",
 "policyLayers":[{"policyId":"acme-organization","revision":2,"sha256":"<sha256>"},{"policyId":"acme-governance","revision":3,"sha256":"<sha256>"}],
 "risk":{"tier":"high","policyChange":false,"paths":[{"path":"src/auth/login.go","tier":"high","rules":["auth-code"]}]},
 "gates":[{"gateId":"g-design","stage":"design","mode":"human","status":"passed","approvals":1,"required":1,"codes":[]}],
 "codes":["GATE-APPROVALS-MISSING"],
 "findings":[{"code":"GATE-APPROVALS-MISSING","gateId":"g-final"}]}
```

`policyLayers` lists the parent layers in `parentPolicies` order and the effective policy last (empty after a loading failure); text output prints one `layer <policyId> <revision> <sha256>` row each. Gate `status` is `passed`, `blocked` or `not-evaluated`. A stage gate carries `returns` (the count of §2.7) when it is at least 1; the field is omitted otherwise. `codes` and `findings` are blocking; `result` is `pass` exactly when both are empty. A finding may carry `detail`, a value from a closed set that says which rule it broke: `LIF-EVENT-INVALID` carries one of §2.7, and `ADP-STALE` carries `head-policy` in a pull request that changes the policy (§5 step 9); text output prints it as `detail=<value>` after the other fields, and `gate check` adds after the findings one `hint:` line saying to update the adapters in the same pull request. `notices` (always present) lists approvals that did not count, with their code, gate and file reference; they block only through the gate they failed to satisfy. A loading failure (§5 step 1) gives `blocked` with empty `gates` and `IN-*`/`SCHEMA-*`/`APR-*`/structural codes whose `ref` names the document (or, for `APR-ENTRY-INVALID`, the `approvals/` entry). Exit 0 for `pass`, 4 for `blocked`, following the existing CLI contract.

## 8. Commands (IC-02 revision 4 candidate)

| Command | Effect |
|---|---|
| `aip gate check [--] <request.json>` | Evaluates and prints the verdict |
| `aip gate subject [--] <request.json>` | Prints `policyLayers`, every gate's `subjectDigest` and the approval statement fields, so a human or CI can approve exactly that subject, and the approval brief |
| `aip gate status [--] <request.json>` | Prints the lifecycle state of every stage and a `resume` block. Exit 0 when the event log is valid, 4 otherwise |
| `aip gate event [--] <event-request.json>` | Checks one proposed event as the next event of the log and prints it as JSON and as a `change.yaml` item, or refuses with findings (exit 4). Writes nothing |
| `aip approval sign [--] <sign-request.json>` | Prints a signed `g1-approval-1` document on stdout. Human tool; an agent must not hold a key |
| `aip change <subcommand> [flags]` | Writes the change record and approval files (§8.1, §9.1); `change status` and `change check` evaluate in memory and write nothing |

**`gate status`.** The JSON `data` holds `phase`, `coverage`, `inputs`, `changeId`, `policyDigest`, `valid`, `result` (the verdict of the same request), `blockedBy` (the verdict's blocking `codes`, sorted and unique; empty exactly when `result` is `pass`), `stages`, `resume` and `findings`. Each `stages` entry, in policy order, holds: `stage`, `gateId`, `state`, `holder` (actor or null), `stale`, `returns`, `returnLimit` (more than `maxReturns`), `lastSeq` and `lastAt` (the last event concerning the stage), `gate` (its gate status), `order` (§2.7) and `next`. `next` lists the events legal next on the stage, each with `type`, `by` and, where they apply, `actorId`, `kinds` and `targets`. The values of `by` are:
- `any`: an actor whose kind is in `kinds`;
- `holder`;
- `last-submitter`;
- `other-than-holder`: the takeover of a stale claim.

`resume` holds `actionable` (stages that are held, or claimable now), `openQuestions` (ids of open blocking questions) and `missingApprovals` (every human gate evaluated in the request's phase that is short of approvals, with `approvals`/`required`; in `design` phase the gates of `subject: tree` stages and the final gate are `not-evaluated` and therefore not listed). `valid` is false and `stages` is empty when loading stopped, or when the log has `LIF-EVENT-INVALID` or `LIF-SUBMIT-MISMATCH`; `findings` then says why. A change still in progress (pending stages, missing approvals, `order: violated`) is valid. The text rows are `blocked-by <code> …` (right after `result:`, only when the result is `blocked`), then `stage <id> <state> [holder=<kind:id>] [tool=…] stale=<bool> [takeover-after=<time>] returns=<n> [return-limit] [last=<seq>@<at>] gate=<gateId> status=<status> order=<order>`, then one `next <id> <type> by=<by> [actor=…] [kinds=…] [targets=…]` row per legal event, then `resume actionable <id>`, `resume question <id> text=<text>` (the question's text, cut after 160 characters with `...`) and `resume approvals <gateId> <n>/<m>`. A claimed stage also carries `takeoverAfter` in JSON (and `takeover-after=` in text): its claim time plus `claimTtlHours`; a takeover `claim` by another actor is legal only strictly after it.

**`gate event`.** The event request (`g1-event-request-1`) holds `request` (path to a `g1-request-1`, relative to the event request), `type`, `stage`, `actor`, `at` and the optional `to`, `target`, `reason` and `deliverable`. `deliverable` is a path relative to the change directory and is allowed only for `submit`; it defaults to the stage entry's deliverable path. The command computes `seq` and `prev` from the log and, for a submit, `deliverableSha256` from the file. It refuses the event, with findings and exit 4, when the request does not load, or when the event would be illegal as the next one (`LIF-EVENT-INVALID` with the position it would take and the `detail` of the rule, §2.7, `PER-FILL-NOT-ALLOWED`, `SOD-REVIEWER-IS-AUTHOR`). A `deliverable` on another type is `field-forbidden:deliverable`, a submit with no deliverable path `field-required:deliverable` (both with `path` = `/deliverable`). When the log is already invalid, it refuses with the position and detail of the first bad event. Otherwise it prints `aip gate event: legal`, the event as one compact JSON line in the field order of §2.2, and the same event as a YAML list item (two-space indent, strings double-quoted) ready to append under `events:`. The JSON `data` is `{legal, event, yaml, findings}`. The actor appends the event; the command never writes the change file. The event's `at` is supplied by the actor, like `now` is supplied by the caller.

**Approval brief.** Whenever the request was evaluated (no loading, floor or layer finding), the `gate subject` result carries `brief`: what the human approves, built only from the loaded inputs and the evaluation of the same request. It is display only and never changes a verdict. It holds:

- `tier` (effective risk tier) and `policyChange`;
- `paths`: the changed paths with tier and rule ids as in `risk.paths` (§7), at most 200, and `pathsOmitted`, the number left out;
- `stages`, in policy order: `stage`, `persona` and, when the change has an entry, `producer` (`kind`, `id`, `tool`), `deliverable` (`path`, `sha256` of the file as read, empty when absent), `sources` (`sourceId`, `version`) and `escalate`; when the event log is valid, also `lifecycle` (`state`, `holder`, `returns`, `returnLimit`, `order`, §2.7);
- `decisions`: the whole decision log (`id`, `kind`, `stage`, `status`, `text`, `resolution`, `resolvedBy`), open items first, otherwise in change-record order;
- `checks`: every check some stage requires at the effective tier, with its `outcome` (`missing` when the supplied checks lack it, `not-supplied` in `design` phase) and the `stages` requiring it;
- `gates`: every gate with `mode` and `approvals`/`required` counted as in the verdict.

In `design` phase it shows what is known (no diff, no check results). The text form prints one `brief ...` row per item (`brief risk`, `brief path`, `brief paths-omitted`, `brief stage`, `brief source`, `brief lifecycle <stage> <state> [holder=…] returns=<n> [return-limit] order=<order>`, `brief decision`, `brief check`, `brief gate`); every input value is quoted like every other text value (a value holding a space, a control or a non-printable character is a quoted Go string), so no input can split a row or forge another.

Sign request (`g1-sign-request-1`): `request` (path to a `g1-request-1`), `gateId`, `decision`, `approverId`, `keyId`, `keyFile` (PKCS#8 PEM Ed25519 private key), `issuedAt`, `expiresAt`, `reason` (§2.3; signed, required for `approve` and `reject`). For `risk-override` the tier and override reason come from the change record.

The CLI still reads no environment, network or subprocess. The commands of this table other than `change` write no file. `approval sign` additionally reads the key file its sign request names. It never prints key material. `gate event` additionally reads its event request and, for a submit, the deliverable file. The `change` commands write only what §9.1 allows.

Size limits: a `change.json` may hold 1 MiB, which is room for the 2,000 events. A `change.yaml` (or `change.yml`) stays within the D3 limits of the safe YAML subset, 65,536 bytes and 2,048 parser events per document; these limits belong to D3 and are the same for every YAML document the gate reads. The parser-event limit is reached first: a canonical record holds about 100 to 120 events and decisions together (an event costs about 20 parser events, a decision about 12). A change that needs a longer record uses `change.json`: `change convert --format json` moves an existing record there (§8.1), `change init --format json` starts there.

### 8.1 Change-record authoring (`aip change`)

Added 2026-12-10 under owner approval: the CLI may write the change record itself, so that nobody hand-writes request files, event requests, YAML events, digests, stage entries, sign requests or approval files. The commands are conveniences (§9.1).

Every subcommand takes `--change <changeId>` (required, except for the read-only `status` and `check`: without it they use the only change directory under `<repo>/.ai/changes/` that holds a change file; when there are several, with `--subject` they use the one change directory whose change file the subject's `changedPaths` add (status `A`; a pull request adds exactly one, `CHG-RECORD-NOT-NEW`, `CHG-FOREIGN-RECORD`); otherwise they refuse with `invalid_invocation` naming the changes found, most recently modified change file first, and say to pass `--change`. They never choose by verdict. Merged change directories stay under `.ai/changes/` as history, so several directories are the normal case), `--repo <dir>` (default `.`), `--policy <file>` (default `<repo>/.ai/standards/aip-governance.yaml`), `--policy-path <path>` (the request's `policyPath`, default `.ai/standards/aip-governance.yaml`) and `--at <time>` (RFC 3339 UTC with `Z`). `--at` is the time the command acts at: the event time, the approval's `issuedAt` and the request's `now`. Without it the command reads the system clock (UTC, whole seconds); the clock is read by no other command, and `gate check` keeps taking `now` from its request. Paths on the command line resolve against the current directory. The change directory is `<repo>/.ai/changes/<changeId>/`.

Each subcommand except `init` loads a `g1-request-1` built in memory (never written): phase `design` with `policy`, `policyPath`, `repoRoot` = `--repo`, `change` = the change directory and `now` = `--at`; with `--subject` (which needs `--checks`, and allows `--attestations`) phase `merge`, where the merge rules apply unchanged (the policy must then lie outside the repository, `IN-POLICY-UNTRUSTED`). `approve`, `status` and `check` also take `--parent-policy <file>`, repeatable: the request's `parentPolicies` in the order given (most general first, §2.6), so a final gate is signed over the same layer digests the CI binds. The request is validated against `g1-request-1` like a request file; a loading finding refuses the command.

| Subcommand | Effect |
|---|---|
| `init --title <t> --requester <kind:id> [--format yaml\|json]` | Creates the change directory (and `.ai/changes/` when missing) and a valid `change.yaml` (or `change.json`) with `policy` = the policy file's `policyId`, `revision` and SHA-256, and empty `stages`, `decisions` and `events`. Refuses (`CHG-RECORD-EXISTS`) when a change file exists |
| `claim\|submit\|handoff\|release\|return\|reopen --stage <s> --actor <kind:id[:tool]> [--to <kind:id[:tool]>] [--target <s>] [--reason <t>] [--deliverable <path>]` | Builds the next event exactly as `gate event` does (the subcommand is the `type`; same `seq`, `prev`, deliverable digest, legality check and findings, `detail` included) and appends it |
| `submit … [--source <sourceId>@<version>@<sha256>]… [--escalate]` | Also creates or replaces the stage entry so that it matches the event: `producer` = the actor, `deliverable` = the path (the flag, else the existing entry's) and the digest of its bytes, `sources` = the `--source` values (none: empty), `escalate` = whether `--escalate` is given, `createdAt` = the event time. A source's `sha256` is the digest of the content the producer read from the source (G1 never fetches or checks it, §11); `--source <sourceId>@<version>@file:<path>` takes it as the SHA-256 of a local file holding a saved copy of exactly that content (at most 8 MiB; unreadable: `CHG-ARG-INVALID`) |
| `decision add --kind blocking-question\|assumption\|decision --stage <s> --text <t> [--id <id>]` | Appends a decision with status `open` (`accepted` for the kind `decision`, the only status §2.2 allows it); the default id is the first free `d<n>`. The stage must be a policy stage (`DEC-STAGE-UNKNOWN`); a used id is `CHG-DECISION-EXISTS` |
| `decision resolve --id <d> --resolution <t> --by <kind:id> [--status answered\|accepted\|rejected]` | `--by` is `human:<id>` or `agent:<id>` without a tool (a resolver is an actor of §2.2; who answered is a record, and what makes the answer binding is the human approval of the stage's gate). A blocking question becomes `answered`; an assumption `accepted` or `rejected` (`--status` required); a `decision` cannot be resolved (`CHG-DECISION-STATUS-INVALID`). Records `resolvedBy` and `resolution`, replacing an earlier resolution (which makes approvals bound to it stale, §2.2) |
| `approve --gate <g> --approver <id> --key <file> --reason <t> [--decision approve\|reject] [--valid-hours <n>] [--subject … --checks … [--attestations …]]` | Computes the gate's subject as `gate subject` does, prints the gate's `subjectDigest` and the approval brief (§8), signs as `approval sign` does and writes `approvals/<gate>-<approver>.json` (compact JSON, LF), replacing an earlier file of that name. A gate bound to the tree (a `subject: tree` stage, the final gate, `risk-override`) needs `--subject` (`CHG-SUBJECT-REQUIRED`). The key id is that of the approver's trusted key whose public half the key file matches (`SIGN-KEY-MISMATCH` otherwise). `expiresAt` = `issuedAt` + `--valid-hours` (default 168, capped at `approvalMaxAgeDays`). With `--subject`, an approver whose id or one of whose `platformIds` is in `subject.actors` gets a `warning:` line (the approval will not count, `SOD-APPROVER-IS-AUTHOR`, §6); the file is still written |
| `repin` | Sets the record's `policy` (`policyId`, `revision`, `sha256`) to the policy file read (`--policy`, default the repository's), for an open pull request after a policy change merged into its target branch. Refuses with `CHG-POLICY-CURRENT` when the record already pins exactly that. Writes like every writing subcommand (lock, `--dry-run`, canonical form). Prints one `warning:` line per counted-before approval of the change whose `policyDigest` differs from the new digest: those approvals no longer count (`AUTH-STALE-POLICY`, by design: an approval binds the policy digest, §2.3) and must be signed again |
| `convert --format json` | Writes the record of `change.yaml` or `change.yml`, unchanged, as `change.json` in canonical form, then removes the YAML file (only while its bytes are still those converted; otherwise `CHG-CONCURRENT-MODIFICATION` and both files remain, `IN-CHANGE-AMBIGUOUS`, until one is deleted). One way: a `change.json` is refused (`CHG-ARG-INVALID`, `path` `--format`). Conversion preserves the record semantics. Committing the format change changes the content tree and invalidates tree-bound approvals. An approval-only commit preserves the content tree (§2.4). Output: `wrote …/change.json (converted from change.yaml)` and `removed …/change.yaml (replaced by change.json)` (`would remove` with `--dry-run`) |
| `status`, `check [--subject … --checks … [--attestations …]]` | `gate status` and `gate check` on the in-memory request: same data, exit codes and text, with the header `aip change status:` or `aip change check:`. They write nothing. `gate check <request.json>` stays the form a CI runs |

**Writing.** A writing subcommand reads the change file once, builds the new record from the model and serializes it canonically: YAML in block style with the keys in §2.2 order, every string double-quoted, two-space indentation; JSON with the same key order and two-space indentation; both UTF-8 without BOM, LF line ends, deterministic. Comments and the layout of a hand-written `change.yaml` are not preserved; `.yml` and `.json` records are rewritten in their own format. Before writing, the new bytes are parsed again with the strict loader and validated against `g1-change-1`; serializing what was read back must give the same bytes; for an event, the record as read back must replay legally with the event as its last one; and a `change.yaml` must stay within the D3 limits (65,536 bytes, 2,048 parser events): a write past them is refused with `CHG-RECORD-TOO-LARGE-FOR-YAML` (`ref` `change`) and a hint to run `change convert --format json` (a longer record needs `change.json`). Any failure writes nothing. The write itself is atomic: a temporary file in the same directory, fsync, rename. Writers exclude each other with a lock file (§9.1) held from before the change file is read until after the rename, so the plan is built from the bytes the rename replaces. Just before the rename the file is read again; when its bytes differ from those the command read at the start (a writer that does not take the lock, such as an editor), or a file appeared where `init` expected none, the write is refused (`CHG-CONCURRENT-MODIFICATION`) and the other writer's bytes stay. When the change file read was not in canonical form (a hand edit), the output adds one line `note: <change file> was rewritten in canonical form; comments were not kept`. Every directory on the path from `--repo` down is checked: a link or reparse point is `CHG-PATH-UNSAFE`. A change id that is not an `id` (§2) is refused before anything is read; a deliverable path that would leave the change directory is refused (`SCHEMA-INVALID`, `ref` `event-request`) and nothing is written.

**Keys.** The key file must resolve, with every link resolved, outside `--repo` (`CHG-KEY-INSIDE-REPO`, checked before the file is read). It is read like `approval sign` reads it; no output, finding, written file or temporary file carries key material.

**Output.** Text: `aip change <subcommand>: written` (or `dry-run`), then one line per effect, `wrote <path> (<effect>)` with `<path>` repository-relative, for example `wrote .ai/changes/chg-0001/change.yaml (event 7 submit design)`, `(event 15 return review, target design)` or `(event 9 handoff develop, to agent:codex-7781)`; `approve` prints `gate <gateId> <subjectDigest>` and the `brief` rows first and ends with the trust lines. `--dry-run` (every writing subcommand) prints `would write <path> (<effect>)` followed by the complete bytes and writes nothing. JSON `data`: `{written, dryRun, writes: [{path, effect, content}], event, gateId, subjectDigest, brief, findings, warnings, notes}` (`content` only with `--dry-run`; `warnings` and `notes` only when present). A refusal is exit 4 with `aip change <subcommand>: refused`, `finding` rows, `hint:` rows and `written: false` (JSON `{written: false, …, findings}`). The hints are text only: where a missing policy or change file was looked for (`IN-FILE-MISSING`), the form of `--by` and `--source` (and, for `--source …@file:`, that the named file cannot be read), "run the command again" after `CHG-LOCKED` or `CHG-CONCURRENT-MODIFICATION`, the base-policy copy and `change repin` after `CHG-POLICY-STALE`, `change convert` after `CHG-RECORD-TOO-LARGE-FOR-YAML`, the meaning of `ref` (the event's position in the log) after `LIF-EVENT-INVALID`, for `claim-not-stale` the holder and the time after which a takeover is legal, for `not-holder` the holder, for `dependency:<stage>` that stage's state, for `reason-required` that the subcommand needs `--reason`, for `approve` of a gate whose bound stages are not yet submitted (`STG-MISSING`; then no `SIGN-GATE-UNKNOWN`, which is reserved for a gate the policy does not have) the stages to submit first, and, for a change file that is not YAML (`D3-SYNTAX`), that the line named is where the enclosing mapping or list starts. `status` and `check` print the same hints before the trust lines (`status` also the `CHG-POLICY-STALE` hint of its verdict), and a `notice:` line for each governed file read (policy inside the repository, change file, deliverables, adapters) that has CR LF line endings when `<repo>/.gitattributes` has no rule with `eol=` or `-text`; for that notice they also read `<repo>/.gitattributes`. A value of the wrong form is `CHG-ARG-INVALID` with `path` = the flag; no finding echoes a value. An unknown subcommand or flag, a repeated flag (except `--source` and `--parent-policy`), a missing required flag or value, an operand, `--source`/`--escalate` on another subcommand than `submit`, `--checks` or `--attestations` without `--subject` or `--subject` without `--checks` is `invalid_invocation`, exit 2; the text form names the problem (the flag, or the position of an argument that is not a flag, never the token itself) and prints the subcommand's usage line; the JSON diagnostic keeps its fixed fields.

Codes added: `CHG-ARG-INVALID`, `CHG-RECORD-EXISTS`, `CHG-RECORD-TOO-LARGE-FOR-YAML`, `CHG-POLICY-CURRENT`, `CHG-CONCURRENT-MODIFICATION`, `CHG-LOCKED`, `CHG-PATH-UNSAFE`, `CHG-WRITE-FAILED`, `CHG-RECORD-INVALID`, `CHG-KEY-INSIDE-REPO`, `CHG-SUBJECT-REQUIRED`, `CHG-APPROVAL-NAME-INVALID`, `CHG-DECISION-UNKNOWN`, `CHG-DECISION-EXISTS`, `CHG-DECISION-STATUS-INVALID`; refusals of `approve` reuse the `SIGN-*` codes.

**Reserved names.** The IC-02 grammar reserves the Core command names only as sole top-level tokens (and after `help`). `change claim`, `change handoff` and `change status` are two-token rows of the candidate `change` namespace, named after the G1 event types of §2.7; the top-level `claim`, `handoff`, `status`, `next` and `transition` stay `command_unavailable`, and no `change` subcommand implements or renames a Core command.

## 9. Packages and ownership

| Package | Content | Rule |
|---|---|---|
| `internal/authority` | Statement bytes, sign, verify, attestation mapping, validity window | Pure; standard library only; knows nothing about policy stages |
| `internal/govern` | Model, floors, layers, patterns, risk, digests, decisions, lifecycle replay and proof of order, stage and gate evaluation | Pure, deterministic, no I/O; uses `internal/authority` results |
| `internal/g1` | Embedded candidate schemas, strict loading, mapping to the model, file digests with path confinement, request handling, change-record authoring and its canonical serialization (§8.1) | Only place that touches files; writes only through its `WriteFS` |
| `internal/cli` | The commands above | Thin; contract bump recorded in the IC-02 revision 4 proposal |

No new module dependency (IC-02 revision 1 allowlist).

### 9.1 What the change commands may write

- Only the writing `change` subcommands (`init`, the six event subcommands, `decision add`, `decision resolve`, `approve`, `repin`, `convert`) write, and only beneath `<repo>/.ai/changes/<changeId>/`: the change file (`change.yaml`, `change.yml` or `change.json`) and `approvals/<gate>-<approver>.json`, plus the directories `.ai/`, `.ai/changes/`, the change directory and `approvals/` when missing, a temporary file next to the file written, which is renamed over it or removed, and the lock file `.change.lock` in the change directory. `convert` alone also removes a file: the `change.yaml` or `change.yml` it replaced by `change.json`. Nothing else is ever written or removed: no deliverable, no request, subject, checks or policy file, no key. With `--dry-run` nothing is written, no lock is taken and no directory is created.
- **One writer at a time.** Every writing change command holds an OS lock on the same regular file, `.change.lock`, from before planning through the write or refusal. The OS releases the lock when the handle closes or the process exits. File age never authorizes takeover. An active holder can be waited on for up to two seconds before `CHG-LOCKED`. Keep the lock file at its original path and ignore it along with temporary files. Use a local filesystem with working OS locks and a single authoring version; an earlier AIP writer or a manual editor does not participate in this lock. A verifier built with `aip_verifier_only` refuses change writes with `CHG-AUTHORING-DISABLED` before acquiring the lock. Read-only and dry-run operations remain available.
- **Interrupted conversion.** When a process stops after creating JSON and before deleting the YAML source, the verifier reports `IN-CHANGE-AMBIGUOUS`. Repeat `change convert --format json`. It removes the YAML only if the sole YAML record corresponds byte-for-byte to the canonical JSON replacement. Divergent records stay in place for inspection.
- Every other command (`gate *`, `approval sign`, `validate`, `resume check`, `change status`, `change check`) writes nothing. No command reads the network, a subprocess or the environment; the system clock is read only by the `change` subcommands, only when `--at` is absent.
- The commands are conveniences. They write exactly the documents §2.2 and §2.3 define, which a person or another tool may write by hand. The gate verdict depends only on the documents, never on which tool wrote them: the same record written by hand and by the commands gives the same `gate check` output byte for byte. A command-generated change record is no more trustworthy than a hand-written one. In either record, only a signed approval verified against the approver’s key in the trusted policy provides identity evidence (§6). Platform attestations come from outside the record. The event log remains declarative (§2.7). Approval evidence (§6) and CI exclusions (§2.4) serve separate purposes.

## 10. Mandatory negative scenarios

Each must be a test that fails closed with the named code:

1. A stage has no entry or no file: `STG-MISSING`, `STG-DELIVERABLE-MISSING`.
2. Approval text without a valid signature: does not count; `GATE-APPROVALS-MISSING`.
3. Approval signed by a key that is not in the trusted policy, including a key added to the policy copy in the change's own checkout: `AUTH-UNKNOWN-KEY`.
4. A commit after approval: `AUTH-STALE-SUBJECT`.
5. A deliverable edited after approval: `STG-DIGEST-MISMATCH` or `AUTH-STALE-SUBJECT`, and dependent gates blocked.
6. Replay of an approval on another change or gate: a committed approval file of another change is `APR-ENTRY-INVALID`; an attested one is `AUTH-WRONG-CHANGE`; a signed one moved to another gate is `AUTH-BAD-SIGNATURE`.
7. The author approves their own work; the reviewer is the developer: `SOD-APPROVER-IS-PRODUCER`, `SOD-REVIEWER-IS-AUTHOR`.
8. `declaredRisk: low` on a change touching a high-risk path: tier stays high.
9. Risk override against an explicit rule, or without an authorized approval: refused.
10. A failed, skipped, `not_run`, unknown or missing required check, with every human approval present: still blocked.
11. Check results for another tree: `CHK-STALE`.
12. The change edits the policy or a workflow file: tier high, `GATE-POLICY-OWNER-MISSING` without a policy owner.
13. The change record cites an older policy digest: `CHG-POLICY-STALE`.
14. Open blocking question: `DEC-BLOCKING-OPEN`.
15. An agent fills a human-only persona: `PER-FILL-NOT-ALLOWED`.
16. A persona cites a source outside its contract; a mandatory source is not cited.
17. Expired approval; approval not yet valid.
18. A policy without a human final gate, or that lowers approvals at higher risk: `POL-FLOOR-*`.
19. Dirty subject: `SUBJ-DIRTY`.
20. Stale adapter digest: `ADP-STALE`.
21. Schema-invalid input never reaches semantic evaluation.
22. An approver whose platform id is in `subject.actors` approves any gate (stage, final, `risk-override`), even when every declared producer id names someone else: `SOD-APPROVER-IS-AUTHOR`, `GATE-APPROVALS-MISSING`.
23. A non-approval file in `approvals/` (for example `payload.sh`): `APR-ENTRY-INVALID`.
24. A subdirectory, an oversized, malformed or schema-invalid file, or an approval of another change in `approvals/`: `APR-ENTRY-INVALID`.
25. A code file (for example `impl.js`) in the change's own directory gets a tier; only the change file, the declared deliverables and `approvals/<name>.json` are change-record paths.
26. A changed path in another change's directory: `CHG-FOREIGN-RECORD`.
27. A blocking question with status `accepted` or `rejected`: invalid input (`SCHEMA-INVALID`).
28. An attested `reject` blocks even when enough approvals are present: `GATE-REJECTED`.
29. One public key under two approvers: `POL-FLOOR-DUPLICATE-KEY`; an approver without a platform id: `POL-FLOOR-NO-PLATFORM-ID`.
30. A signed approval whose window exceeds `approvalMaxAgeDays`: `AUTH-WINDOW-TOO-LONG` (and `approval sign` refuses it); an attestation older than it: `AUTH-EXPIRED`. A policy inside `repoRoot` in merge phase: `IN-POLICY-UNTRUSTED`.
31. A pull request that reuses an already merged change record (its change file is not added with status `A`): `CHG-RECORD-NOT-NEW`.
32. An approval or attestation without a reason, with an empty, over-long or control-character reason: `SCHEMA-INVALID` (merge phase: `APR-ENTRY-INVALID` for a committed approval file), and `approval sign` refuses; a reason edited after signing: `AUTH-BAD-SIGNATURE`.
33. A repository policy that lowers a parent layer's `minApprovals`: `POL-LAYER-WEAKENED`.
34. A repository policy that removes a parent layer's stage: `POL-LAYER-WEAKENED`.
35. A repository policy that turns a parent layer's `human` gate mode into `auto`: `POL-LAYER-WEAKENED`.
36. A repository policy that removes a parent layer's protected path: `POL-LAYER-WEAKENED`.
37. A repository policy that lowers a parent layer's risk rule tier: `POL-LAYER-WEAKENED`.
38. A parent policy layer inside `repoRoot` in merge phase: `IN-POLICY-UNTRUSTED`.
39. An earlier event edited, removed or reordered, or a `seq` or `prev` that breaks the chain: `LIF-EVENT-INVALID` at that position; `gate status` exits 4.
40. A claim before every dependency is submitted (a skipped stage), a second holder of a claimed stage, a submit, handoff or release by a non-holder, a submit by the former holder after a handoff, an event later than `now` plus 5 minutes or earlier than the previous event: `LIF-EVENT-INVALID`.
41. A merge with a stage that is returned, claimed, released or never submitted: `LIF-STAGE-NOT-SUBMITTED`.
42. Review returns develop; develop and the stages after it are reworked, with identical bytes: the approvals given before the return count no longer (`AUTH-STALE-SUBJECT`, `GATE-APPROVALS-MISSING`); the design approval, which the return did not reach, still counts.
43. A stage entry whose producer or digest differs from its latest submit: `LIF-SUBMIT-MISMATCH`.
44. An agent claims or submits a stage of a human-only persona: `PER-FILL-NOT-ALLOWED` (and `gate event` refuses it); a submitter of a stage reviews it after a reopen and handover: `SOD-REVIEWER-IS-AUTHOR`.
45. A stage returned more than `maxReturns` times: its gate is human at every tier and lists `returns`.
46. A takeover of a claim at or before the TTL boundary: `LIF-EVENT-INVALID`; strictly after it: legal.
47. `sequencing: strict` with code committed before the design deliverable or before the design approval: `LIF-ORDER-CODE-BEFORE-DESIGN`; `recorded`: shown, not blocking.
48. A subject whose last commit is not `headCommit`: `IN-SUBJECT-INVALID`.
49. A lifecycle setting outside its range, or a child policy that relaxes a parent's lifecycle setting: `POL-FLOOR-VALUE`, `POL-LAYER-WEAKENED`.
50. A pull request that changes the policy but leaves the adapters at the trusted digest: `ADP-STALE` with `detail` `head-policy`; with the adapters at the head policy's digest it passes (with a policy owner); adapters at any other digest, or at a head digest in a pull request that does not change the policy: `ADP-STALE`; a deleted policy, or no in-repository copy at `policyPath`: the trusted digest applies; a change record that pins the head policy instead of the trusted one: `CHG-POLICY-STALE`.
51. Concurrent `change` writers on one record: the number of success reports equals the number of stored events and decisions, the chain replays, and the others are refused with `CHG-LOCKED` or a lifecycle finding.

The positive scenario runs one change through every stage twice, once with every producer marked as one agent tool and once as another, with the same verdict.

## 11. Differences from P1 and open points

Informative background: [G1 threat model and evidence limits](../../../docs/governance/g1-threat-model.md).

- Personas are a policy registry, not the P1 six-role enum (owner direction 2026-12-09).
- No tenant/run/attempt scope, artifact registry, context snapshots or assignment records. Sources are declared and cited, not fetched: no live MCP call exists in G1.
- Layered policy (organization, domain, project, repository) with a no-weakening rule is part of the slice (§2.6), as an explicit list of trusted parent files in the request. How a CI job obtains the parent files (another protected repository, a release artifact) is open.
- `.ai/changes/` is a candidate location; its mapping to the Accepted story contract (`aip-story-1`) and the RFC layout is open.
- Not decided here: key custody, production approval source, trusted CI provider. The default maximum approval lifetime (30 days, `approvalMaxAgeDays`) is a candidate value.
- The G1 lifecycle (§2.7) is a candidate log inside the change record, driven through `gate status`, `gate event` and the `change` commands (§8.1). It neither implements nor renames the reserved Core commands (`claim`, `transition`, `handoff`, `status`, `next`), and its mapping to the Core lifecycle is open. The defaults `maxReturns` 3 and `claimTtlHours` 72 are candidate values. Event times and the commit list are caller-supplied.
