// Package govern is the pure domain model of the G1 governed change gate (protocol/governance/g1/README.md):
// policy floors, path patterns, risk, subject digests, decisions, stage and gate evaluation. It performs no
// file, network, clock, environment or subprocess access and depends on the standard library only. Output
// is deterministic: the same Input always yields the same Result, byte for byte once marshalled.
//
// # API
//
//   - ValidatePolicy(p, policyPath) checks the §2.1 protocol floors (POL-FLOOR-*).
//   - Evaluate(in) applies §5 in order and returns a Result shaped like §7.
//   - SubjectDigests(in) returns gateId -> subjectDigest (§3) for every gate approvable in the phase.
//   - MatchPath(pattern, path) implements the §2 path patterns.
//
// # Caller obligations (internal/g1)
//
//   - Documents are parsed and schema-validated before they reach govern (§5 step 1). govern repeats only
//     the value checks its rules depend on (IN-*) and stops on any of them, as it does on a floor finding.
//   - Policy comes from the trusted location; PolicyDigest is SHA-256 of its exact bytes, lowercase hex;
//     PolicyPath is its repository-relative path, which floor 6 protects.
//   - Deliverables is keyed by stage id. Exists must be false for a file that is absent or whose path
//     leaves the change directory; SHA256 is the digest of the exact file bytes.
//   - Adapters must hold an entry for every policy adapter path: Exists=false when the file is absent,
//     otherwise SHA256 carries the value of its `aip-policy-digest:` line ("" without one). A policy
//     adapter path with no entry fails closed with ADP-NOT-SUPPLIED.
//   - Approvals contains only approvals the authority verifier accepted (known approver, valid signature or
//     attestation, matching changeId, inside the validity window). Its other findings go to Rejected and
//     are reported as notices, never counted. govern checks gate id, subject and policy digests, role and
//     separation of duties.
//   - The change directory being exactly .ai/changes/<changeId> inside repoRoot (§2.5, §5 step 4), the
//     policy file lying outside repoRoot and every approvals/ entry being a valid approval (merge phase)
//     are checked by the loader. govern treats only the change file, the declared deliverables and
//     approvals/<name>.json of .ai/changes/<changeId>/ as change-record paths (no tier, unless protected)
//     and reports any path in another change's directory as CHG-FOREIGN-RECORD. Subject.ContentTree is the
//     head tree without the files .ai/changes/<one segment>/approvals/<name>.json; tree-bound subjects
//     bind base and it, never headCommit/headTree. Subject.Actors is supplied by the CI.
//
// # Result
//
// Result.Codes and Result.Findings are blocking; Result.Result is "pass" exactly when they are empty.
// Result.Notices lists approvals that did not count (AUTH-*, SOD-APPROVER-IS-AUTHOR,
// SOD-APPROVER-IS-PRODUCER) and the verifier's
// Rejected findings; they block only through the gate they failed to satisfy (GATE-APPROVALS-MISSING, or
// RISK-OVERRIDE-UNAUTHORIZED). Findings are sorted by code, gate, stage, path and ref; gates are listed as
// risk-override (when requested in merge phase), stage gates in stable topological order, final gate.
//
// # Fail-closed choices where the specification is silent
//
//   - Input or floor findings stop evaluation; nothing else is reported.
//   - A human gate needs at least one approval even when minApprovals for the tier is 0 (escalation).
//   - A valid current reject blocks an auto gate too.
//   - Decision findings naming a stage are that stage's own codes, so dependent stages are blocked.
//   - Design phase evaluates a deliverable stage only when all its transitive dependencies are deliverable
//     stages; the rest are not-evaluated.
//   - A risk override is refused when it would go below declaredRisk; one that does not lower the tier
//     needs no approval. Override approvers must not be producers of any stage.
//   - Final gate approvers must not be producers of any stage (the final gate binds every deliverable).
//   - A change stage entry for a stage the policy does not define gives STG-UNKNOWN; a decision naming an
//     unknown stage gives DEC-STAGE-UNKNOWN; an approval for an undefined gate is a notice
//     AUTH-WRONG-CHANGE; an approval decision other than approve/reject is a notice AUTH-DECISION-INVALID.
package govern
