# G1 implementer guide: verifying a second G1 verifier with the public vectors

Date: 2026-12-22. **Status: Proposed, experimental.** Like the rest of G1 this guide describes a candidate slice ([G1 specification](../../protocol/governance/g1/README.md)). It is not an Accepted contract, not Core conformance, and passing the vectors is not a conformance claim for a hosting deployment. The specification wins wherever this guide and it differ.

The audience is someone writing an independent G1 verifier (`gate check` and `gate subject` semantics) in any language, who wants to check it against the published black-box vectors without running or reading the Go reference implementation.

## 1. What is published

| File | Role |
|---|---|
| [`protocol/governance/g1/vectors/suite.json`](../../protocol/governance/g1/vectors/suite.json) | 135 cases: a shared `base` overlay plus per-case `files` overlays on the walkthrough, and the expected outcome of each case |
| [`protocol/governance/g1/vectors/fixtures/`](../../protocol/governance/g1/vectors/fixtures) | The overlay files, byte-exact (LF line ends, no BOM) |
| [`examples/g1-walkthrough/`](../../examples/g1-walkthrough) | The base tree every case starts from |
| [`protocol/governance/g1/vectors/canonical-frames.json`](../../protocol/governance/g1/vectors/canonical-frames.json) | Exact bytes of an event line, a gate subject and an approval statement, with SHA-256 digests, a public key and an Ed25519 signature |
| [`protocol/governance/g1/vectors/strict-results.json`](../../protocol/governance/g1/vectors/strict-results.json) | Full output envelopes of the Go reference CLI, one line per case. Regression data, **not** expectations |
| [`scripts/g1-vectors/main.go`](../../scripts/g1-vectors/main.go) | Reference runner (Go standard library only) that drives any verifier binary through the CLI |
| [`scripts/g1-vectors/oracle.mjs`](../../scripts/g1-vectors/oracle.mjs), [`oracle-verdict.mjs`](../../scripts/g1-vectors/oracle-verdict.mjs) | An independent Node reading of the rules, which must reach every declared expectation; it never runs the Go verifier |
| [`scripts/g1-vectors/generate.mjs`](../../scripts/g1-vectors/generate.mjs) | Deterministic generator of cases 18 onwards (input bytes only; expectations are written by hand in it) |

The first 17 cases are the original public preview and are frozen. Cases 18 to 135 were added for the §10 scenarios; each carries a `description` naming the specification clause its expectation comes from.

## 2. Consuming `suite.json`

For every case:

1. Copy every regular file of `examples/g1-walkthrough/` into an empty scratch directory, keeping relative paths.
2. Apply `base`, then the case's `files` (the case wins on a shared key). A key is a path relative to the scratch directory; a string value names a file relative to `protocol/governance/g1/vectors/` whose bytes replace or create that path (create parent directories); `null` deletes the path. Write bytes exactly; do not translate line endings.
3. Run your verifier on `request.json` in that directory, in merge phase as the request says. With the Go CLI this is `aip --json gate check request.json`, run with the scratch directory as working directory; relative paths in the request resolve against the request file's directory (§2.5).
4. Compare as in §4 below. When the case has `subjects`, also compute the gate subject digests (`gate subject`) and compare them exactly. When it has `status`, run the lifecycle status of the same request (`gate status`); when it has `event`, check the event request file it names as the next event of the log (`gate event`).

Every case is merge phase, `now` comes from the request, and no case needs the network, a clock, Git or a private key. A verifier must not read anything outside the scratch directory.

The keys of the overlay use the walkthrough layout: `trusted/` holds trusted policies (outside `repoRoot`), `head/` is `repoRoot`, `head/.ai/changes/chg-0042/` is the change directory, `subject.json`, `checks.json` and `attestations.json` are the caller-supplied inputs.

### Signed-world cases

Cases whose overlay replaces `trusted/policy.json` together with every approval file use a trusted policy with three approvers whose keys are **published test-only keys** (seed = SHA-256 of `aip-g1-vectors-test-only:<approverId>`). You never need these seeds: the fixtures already carry the signatures. They exist so the generator is reproducible, and they must never be trusted outside these vectors.

## 3. The envelope

`aip --json gate check` prints one JSON object. The vectors read these members:

```json
{"cliContract":"ic02-cli-4","command":"gate check","ok":false,
 "data":{"result":"blocked","phase":"merge","coverage":"g1-candidate","inputs":"supplied",
         "changeId":"chg-0042","policyDigest":"<sha256>","policyLayers":[…],
         "risk":{"tier":"medium","policyChange":false,"paths":[…]},
         "gates":[{"gateId":"g-develop","stage":"develop","mode":"human","status":"blocked","approvals":0,"required":1,"codes":["GATE-APPROVALS-MISSING"],"returns":4}],
         "codes":["GATE-APPROVALS-MISSING"],
         "findings":[{"code":"GATE-APPROVALS-MISSING","gateId":"g-develop","stage":"develop"}],
         "notices":[{"code":"AUTH-STALE-SUBJECT","gateId":"g-review","ref":"approvals/g-review-approver-one.json"}]},
 "error":{"code":"validation_failed",…}}
```

- Exit status `0` with `result: pass`, `4` with `result: blocked` (§7).
- `codes` is the sorted, de-duplicated list of blocking finding codes; `result` is `pass` exactly when it is empty.
- A finding or notice may carry `gateId`, `stage`, `ref`, `path` and `detail`.
- `risk.tier` is the effective tier; each entry of `gates` has `mode`, `status` (`passed`, `blocked`, `not-evaluated`) and `returns` when at least 1.
- After a loading failure (§5 step 1) or a floor or layer finding (step 2), `gates` is empty.

An implementation with a different output shape needs an adapter that maps its verdict onto these members. Only the members above are compared in normal mode.

## 4. How expectations are compared

| Case member | Rule |
|---|---|
| `exit`, `result` | Equal. `cliContract` must equal the suite's `cliContract` (`ic02-cli-4`) for the Go CLI; another implementation maps its own contract token or skips this check |
| `findings`, `notices` | **Subset**: every expected item must match at least one actual item. Actual output may contain more (dependent-stage findings, other notices) |
| item matching | `code` equal, or, when the expected `code` ends in `*`, a prefix match (the specification names some codes only by family, `POL-FLOOR-*`). Every other expected field that is present (`gateId`, `stage`, `detail`, `ref`, `path`) must be equal; absent fields are wildcards |
| `codes` (optional) | The exact sorted list `data.codes`. Used where the specification fixes the whole blocking set, for example "loading stops" (§5 step 1) |
| `tier` (optional) | Equal to `data.risk.tier` |
| `gates` (optional) | For each listed gate, each listed field among `mode`, `status`, `returns` is equal (a missing `returns` counts as 0) |
| `subjects` (optional) | `gate subject` exits 0 and every listed gate's `subjectDigest` is equal |
| `status` (optional) | `gate status` (§8): exit status (0 exactly when the event log is valid), `data.valid`, and for each listed stage its `state` and `order` (`ok`, `violated`, `not-applicable`) |
| `event` (optional) | `gate event <request>` (§8): exit status, `data.legal`, and the listed findings as a subset |
| strict mode | Not a conformance test. It compares the whole envelope with the Go reference output and therefore pins incidental choices (array order, dependent findings, wording) |

A pass case with `codes: []` expects no blocking finding at all.

## 5. Canonical bytes and digests, with one worked example

Every digest is SHA-256 over raw bytes; nothing is normalized. All three formats below are in [canonical-frames.json](../../protocol/governance/g1/vectors/canonical-frames.json) as base64 so they can be checked without the CLI.

**Event line (§2.7).** `AIP-G1-EVENT` LF, then fourteen values joined by one TAB (0x09) each, then LF: `seq`, `type`, `stage`, `actor.kind`, `actor.id`, `actor.tool`, `at`, `to.kind`, `to.id`, `to.tool`, `target`, `reason`, `deliverableSha256`, `prev`; an absent value is empty. The first event of the walkthrough (shown with `\t` and `\n` for the bytes 0x09 and 0x0A):

```
AIP-G1-EVENT\n1\tclaim\tanalysis\tagent\tclaude-session-0042-a\tclaude-code\t2026-12-09T08:40:00Z\t\t\t\t\t\t\t0000000000000000000000000000000000000000000000000000000000000000\n
```

162 bytes, SHA-256 `4c3261e8e2d17bf5cec98d03248881bbf24f14e1a7d6544de816d63138101f58`, which is the `prev` of event 2. `events:<stage>` is SHA-256 of `AIP-G1-EVENTS\n<stageId>\n` plus one `<event digest>\n` per event concerning the stage, in log order (§3).

**Gate subject (§3).** `AIP-G1-SUBJECT\n<changeId>\n<gateId>\n` then the bound items `key\tvalue\n` sorted by key in byte order. For gate `g-analysis` of the walkthrough (a `subject: deliverable` stage with no dependencies and one decision):

```
AIP-G1-SUBJECT\n
chg-0042\n
g-analysis\n
decisions:analysis\t44cd478964c3a8145f1caf3900a509c997acfba52bf164fdb153a4ebedc34fab\n
deliverable:analysis\t1257e593b2ca73b585c2ae02a2f6c39bb7c13091ca348fa08e9b8322efd0a7f0\n
events:analysis\t071d43f88f08c3366adf63ea57b7befbdd6f5a0eac572c2044274b43dfc51f40\n
```

(one line per row above; the line breaks shown are the `\n` bytes), 286 bytes, SHA-256 `5cffcaea60070d4625085dd3bbd124a0334910ec1a76597c19f5e56581b4aa4d`. `deliverable:analysis` is the digest of the bytes of `scope-and-impact.md` as read, not the digest the change record claims; `decisions:analysis` is the `AIP-G1-DECISIONS` framing over the decisions naming `analysis` (§3). A tree-bound gate adds `base` and `tree` (`subject.baseCommit`, `subject.contentTree`); the final gate binds every deliverable, `base`, `tree`, `decisions`, `risk`, `policy` and one `layer:<n>` per parent; `risk-override` binds `tier`, `reason-sha256`, `base`, `tree`.

**Approval statement (§2.3).** ASCII `AIP-G1-APPROVAL`, one 0x00 byte, then eleven values each followed by LF: `schemaVersion`, `changeId`, `gateId`, `decision`, `subjectDigest`, `policyDigest`, `approverId`, `keyId`, `issuedAt`, `expiresAt`, `reason`. For the analysis approval of the walkthrough:

```
AIP-G1-APPROVAL\0g1-approval-1\nchg-0042\ng-analysis\napprove\n5cffcaea60070d4625085dd3bbd124a0334910ec1a76597c19f5e56581b4aa4d\nf9359792ecd4cf27a8142ca4eafb1cf719694677e0c7e1c259d7892f4c167021\napprover-one\nk1\n2026-12-09T12:00:00Z\n2026-12-10T12:00:00Z\nReviewed the public vector.\n
```

274 bytes. The Ed25519 signature (pure Ed25519 over these bytes, no prehash) `VIHOfj05DZUwqbCyZHgn745jyeGLUj3g8DjVWxcnznXMv0x3kIjjf9/DJrHJ0LXKVSoEiTQKB8bHgmApT7oxAw==` verifies against the policy key `iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=` (32 raw bytes, base64). Its `subjectDigest` is the subject digest above; its `policyDigest` is SHA-256 of the exact bytes of `fixtures/base/trusted__policy.json`. No JSON canonicalization is involved anywhere: the JSON files are parsed, and only these line formats are hashed or signed.

## 6. Coverage matrix

Each row is one numbered scenario of §10. "Existing" are the first 17 cases. Positive and boundary controls are listed in parentheses; they make sure a negative case fails for the stated reason and not for a broken fixture.

| §10 | Vectors | Not expressible as a `gate check` vector |
|---|---|---|
| 1 | stage-entry-missing, deliverable-file-missing | |
| 2 | invalid-signature (existing) | |
| 3 | approval-unknown-key (key added to the head copy of the policy) | |
| 4 | stale-approval (existing) | |
| 5 | deliverable-edited-after-approval, deliverable-edited-record-updated | |
| 6 | different-change-approval (existing), attested-approval-other-change, signed-approval-moved-gate (attested-final-approval, attested-platform-id-case) | |
| 7 | approver-is-producer, reviewer-is-author | |
| 8 | declared-low-on-high-path | |
| 9 | override-against-rule, override-without-approval, override-role-missing (override-authorized) | |
| 10 | failed-required-check, missing-required-check (existing), required-check-skipped, required-check-not-run, required-check-unknown | |
| 11 | stale-required-check (existing) | |
| 12 | policy-owner-missing (workflow file), policy-file-edit-owner-missing (policy file) (policy-owner-present) | |
| 13 | policy-pin-digest-stale, policy-pin-revision-stale | |
| 14 | blocking-question-open (also §5 step 6: assumption-rejected, assumption-open-at-merge) | |
| 15 | agent-fills-human-persona | |
| 16 | source-not-allowed, mandatory-source-missing | |
| 17 | approval-expired, approval-not-yet-valid (approval-valid-last-second, approval-valid-at-issue) | |
| 18 | floor-final-gate-optional, floor-approvals-decrease, floor-human-to-auto | |
| 19 | subject-dirty | |
| 20 | adapter-digest-stale | |
| 21 | unknown-version, invalid-schema (existing), schema-invalid-stops-evaluation | |
| 22 | contributor-self-approval (existing: stage and final gates, platform id differing in case), override-approver-is-author | |
| 23 | approvals-script-entry | |
| 24 | different-change-approval (existing), approvals-subdirectory, approvals-oversized, approvals-malformed-json, approvals-schema-invalid, approvals-duplicate-key, approvals-name-percent-encoded (approvals-size-limit-exact) | a link entry: the suite format carries regular files only, and links are not portable to every runner platform |
| 25 | code-file-in-change-directory | |
| 26 | foreign-change-record | |
| 27 | blocking-question-accepted, blocking-question-rejected | |
| 28 | attested-reject | |
| 29 | floor-duplicate-key, floor-no-platform-id | |
| 30 | approval-window-too-long, attestation-older-than-max-age, policy-inside-repo (approval-window-at-max, attestation-at-max-age) | "`approval sign` refuses": the command reads a private key file, and the suite ships no private key |
| 31 | change-record-not-new | |
| 32 | approval-reason-missing, -empty, -too-long, -control-character, approval-reason-edited, attestation-reason-missing, -empty, -too-long, -control-character (approval-reason-500-code-points) | "`approval sign` refuses": needs a private key file, as in 30 |
| 33 | layer-min-approvals-lowered | |
| 34 | layer-stage-removed | |
| 35 | layer-human-mode-relaxed | |
| 36 | weakened-parent-policy (existing) | |
| 37 | layer-rule-tier-lowered | |
| 38 | parent-policy-inside-repo (layer-neutral-parent) | |
| 39 | invalid-transition-history (existing), event-removed, events-reordered, event-seq-mismatch (each also checks that `gate status` exits 4) | |
| 40 | claim-before-dependency, second-holder-claim, holder-claims-again, submit-by-non-holder, handoff-by-non-holder, release-by-non-holder, submit-after-handoff, event-too-late, event-earlier-than-previous (event-at-future-bound) | |
| 41 | stage-never-submitted, stage-claimed-at-merge, stage-released-at-merge, stage-returned-at-merge | |
| 42 | return-rework-identical-bytes | |
| 43 | submit-entry-mismatch (producer; also `gate status` exits 4), submit-entry-digest-mismatch (digest) | |
| 44 | agent-fills-human-persona, event-agent-claims-human-persona (`gate event` refuses), reviewer-after-reopen-handover (event-human-claims-human-persona) | |
| 45 | returned-more-than-max (returned-at-max) | |
| 46 | takeover-at-ttl (takeover-after-ttl) | |
| 47 | strict-quorum-late, strict-attested-order-unproven (existing), strict-code-before-deliverable, recorded-code-before-deliverable (`order: violated` in `gate status`, verdict pass) (strict-quorum-early) | |
| 48 | subject-last-commit-mismatch | |
| 49 | layer-lifecycle-relaxed | the out-of-range half is **not covered**: it is a divergence (§7). lifecycle-setting-out-of-range records the observed `SCHEMA-INVALID` |
| 50 | policy-pr-adapter-trusted-digest, policy-pr-adapter-other-digest, adapter-head-digest-without-policy-pr, record-pins-head-policy (policy-pr-adapter-head-digest, policy-deleted-trusted-digest, policy-path-absent-trusted-digest) | |
| 51 | none | concurrent `change` writers and OS locks: authoring behaviour, not a verdict over supplied documents |

Summary: 51 scenarios. 11 had at least one vector among the first 17; 50 now have at least one. Scenario 51 is not expressible. Four scenarios have an uncovered sub-clause: 24 (link entry), 30 and 32 (`approval sign` refusal), all not expressible; and 49 (out-of-range lifecycle value), a divergence. The positive scenario after §10 is covered by agent-contribution and human-contribution.

## 7. Known limits and open points

- **Subset matching.** Negative cases list the findings that identify the rule; dependent findings are allowed. A verifier that adds unrelated blocking findings still passes those cases unless the case declares `codes`.
- **Only merge phase.** `gate check` and `gate subject` everywhere; `gate status` (exit, validity, state, order) and `gate event` (legality, findings) only in the cases that declare them. Design phase, the approval brief, `resume` and `next`, text output and the authoring commands are not covered.
- **Inputs are supplied, not proven.** The vectors cannot test that CI supplied complete `actors` or a truthful commit list (§2.4); they test the verdict over what was supplied.
- **Strict results are captures.** `strict-results.json` holds the Go reference output, including choices the specification leaves open (order of dependent findings, `ref` text). Do not treat it as normative.
- **Divergences between the specification text and the reference verifier.** These are recorded, not resolved; neither the specification nor the verifier was changed.
  - §10.49 (with §2.1): a lifecycle setting outside its range should give `POL-FLOOR-VALUE`. Observed (`lifecycle-setting-out-of-range`, `lifecycle.maxReturns: 21`): `SCHEMA-INVALID` with `ref` `policy`, because the published policy schema bounds the field (1..20) and §5 step 1 stops first. In the Go code, `POL-FLOOR-VALUE` for these fields is reachable only through the engine API, not through the CLI. The vector pins the observed behaviour; it does not cover the §10.49 wording.
  - §2.7 and §10.43: `LIF-SUBMIT-MISMATCH` applies to every stage "whose latest submit exists" when its entry differs. Observed (`stage-entry-missing`, entry of `qa` removed while its submit event stays): only `STG-MISSING`, no `LIF-SUBMIT-MISMATCH`. The independent oracle, reading the clause literally, reports both. The vector asserts only `STG-MISSING`.
- **Wording points (no behavioural difference):**
  - §2.3 says the `APR-ENTRY-INVALID` `ref` "is the entry name" percent-encoded; the output is `approvals/<encoded name>` (consistent with §7, "the `approvals/` entry"). The vectors assert the prefixed form.
  - Floor codes other than `POL-FLOOR-DUPLICATE-KEY`, `POL-FLOOR-NO-PLATFORM-ID` and `POL-FLOOR-VALUE` are not named in the specification; the vectors match them as `POL-FLOOR-*`.
- **Oracle scope.** The Node oracle is an independent reading for the rules the vectors exercise, with targeted schema checks rather than a JSON Schema engine. Agreement between it and the Go verifier is evidence, not proof, that both follow the specification.
- **Test-only keys.** The signed-world keys are public by construction. A policy that contains one of their public keys is compromised.
