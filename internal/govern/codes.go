package govern

// Input codes (§5 step 1, as far as govern can see). Any of them stops evaluation.
const (
	CodeInPolicyMissing    = "IN-POLICY-MISSING"
	CodeInChangeMissing    = "IN-CHANGE-MISSING"
	CodeInPhaseInvalid     = "IN-PHASE-INVALID"
	CodeInPolicyDigest     = "IN-POLICY-DIGEST-INVALID"
	CodeInSubjectMissing   = "IN-SUBJECT-MISSING"
	CodeInChecksMissing    = "IN-CHECKS-MISSING"
	CodeInSubjectForbidden = "IN-SUBJECT-FORBIDDEN"
	CodeInChecksForbidden  = "IN-CHECKS-FORBIDDEN"
	CodeInChangeInvalid    = "IN-CHANGE-INVALID"
	CodeInSubjectInvalid   = "IN-SUBJECT-INVALID"
	CodeInChecksInvalid    = "IN-CHECKS-INVALID"
	CodeInInternal         = "IN-INTERNAL-ERROR"
	// CodeInLayerInvalid: a parent policy layer is missing, carries no valid digest, or there are more
	// than MaxParentPolicies of them.
	CodeInLayerInvalid = "IN-POLICY-LAYER-INVALID"
	// CodeInNowInvalid: Input.Now is not set (the loader reports an unparsable request time the same way).
	CodeInNowInvalid = "IN-NOW-INVALID"
)

// Lifecycle codes (§2.7, §5 step 6a). All are blocking.
const (
	// CodeLifEventInvalid: the event log breaks a lifecycle rule (sequence, chain, field, time or
	// transition). Ref is the 1-based position of the first offending event and Detail the rule it broke
	// (a Detail* value); lifecycle evaluation stops there and no stage state is reported.
	CodeLifEventInvalid = "LIF-EVENT-INVALID"
	// CodeLifStageNotSubmitted: a stage evaluated in the phase is not in state submitted.
	CodeLifStageNotSubmitted = "LIF-STAGE-NOT-SUBMITTED"
	// CodeLifSubmitMismatch: a submitted stage's change entry names another producer id or deliverable
	// digest than its latest submit event.
	CodeLifSubmitMismatch = "LIF-SUBMIT-MISMATCH"
	// CodeLifOrderCodeBeforeDesign: with sequencing strict, the first code commit of the pull request does
	// not come after the deliverable (and, for a human gate, a counted approval file) of a design stage.
	CodeLifOrderCodeBeforeDesign = "LIF-ORDER-CODE-BEFORE-DESIGN"
)

// CodePolLayerWeakened: the effective policy weakens a parent policy layer (§2.6). It stops evaluation
// like a floor; Ref is "layer:<n>/<element>", n the 0-based index of the parent in parentPolicies.
const CodePolLayerWeakened = "POL-LAYER-WEAKENED"

// Policy floor codes (§2.1). Any of them stops evaluation.
const (
	CodeFloorID          = "POL-FLOOR-ID"
	CodeFloorDuplicate   = "POL-FLOOR-DUPLICATE-ID"
	CodeFloorReference   = "POL-FLOOR-UNRESOLVED-REF"
	CodeFloorCycle       = "POL-FLOOR-CYCLE"
	CodeFloorNoStage     = "POL-FLOOR-NO-STAGE"
	CodeFloorFinalGate   = "POL-FLOOR-FINAL-GATE"
	CodeFloorRiskDefault = "POL-FLOOR-RISK-DEFAULT"
	CodeFloorUnreviewed  = "POL-FLOOR-UNREVIEWED-PRODUCER"
	CodeFloorNoApprover  = "POL-FLOOR-NO-APPROVER"
	CodeFloorPath        = "POL-FLOOR-PATH"
	CodeFloorMonotonic   = "POL-FLOOR-MONOTONIC"
	CodeFloorValue       = "POL-FLOOR-VALUE"
	// CodeFloorNoPlatformID: an approver without a platform id cannot be compared with subject.actors (F1).
	CodeFloorNoPlatformID = "POL-FLOOR-NO-PLATFORM-ID"
	// CodeFloorDuplicateKey: one public key value registered more than once across all approvers.
	CodeFloorDuplicateKey = "POL-FLOOR-DUPLICATE-KEY"
)

// Semantic codes (§5 steps 3-9).
const (
	CodeChgPolicyStale           = "CHG-POLICY-STALE"
	CodeSubjDirty                = "SUBJ-DIRTY"
	CodeChkStale                 = "CHK-STALE"
	CodeChkMissing               = "CHK-MISSING"
	CodeChkNotPassed             = "CHK-NOT-PASSED"
	CodeRiskOverrideRefused      = "RISK-OVERRIDE-REFUSED"
	CodeRiskOverrideUnauthorized = "RISK-OVERRIDE-UNAUTHORIZED"
	CodeDecBlockingOpen          = "DEC-BLOCKING-OPEN"
	CodeDecAssumptionRejected    = "DEC-ASSUMPTION-REJECTED"
	CodeDecAssumptionOpen        = "DEC-ASSUMPTION-OPEN"
	CodeDecStageUnknown          = "DEC-STAGE-UNKNOWN"
	CodeStgMissing               = "STG-MISSING"
	CodeStgDeliverableMissing    = "STG-DELIVERABLE-MISSING"
	CodeStgDigestMismatch        = "STG-DIGEST-MISMATCH"
	CodeStgDependencyBlocked     = "STG-DEPENDENCY-BLOCKED"
	CodeStgUnknown               = "STG-UNKNOWN"
	CodePerFillNotAllowed        = "PER-FILL-NOT-ALLOWED"
	CodeSrcNotAllowed            = "SRC-NOT-ALLOWED"
	CodeSrcMandatoryMissing      = "SRC-MANDATORY-MISSING"
	CodeSodReviewerIsAuthor      = "SOD-REVIEWER-IS-AUTHOR"
	CodeGateApprovalsMissing     = "GATE-APPROVALS-MISSING"
	CodeGateRejected             = "GATE-REJECTED"
	CodeGatePolicyOwnerMissing   = "GATE-POLICY-OWNER-MISSING"
	CodeAdpStale                 = "ADP-STALE"
	CodeAdpNotSupplied           = "ADP-NOT-SUPPLIED"
	// CodeChgForeignRecord: the change touches another change's directory (one PR = one change record).
	CodeChgForeignRecord = "CHG-FOREIGN-RECORD"
	// CodeChgRecordNotNew: the change file of this change is not added (status A) by the change, so an
	// already merged change record and its approvals could be reused (one change record, one PR).
	CodeChgRecordNotNew = "CHG-RECORD-NOT-NEW"
)

// Approval notice codes (§6). They never block by themselves: a non-counting approval blocks only
// through GATE-APPROVALS-MISSING (or a refused risk override).
const (
	CodeAuthStaleSubject      = "AUTH-STALE-SUBJECT"
	CodeAuthStalePolicy       = "AUTH-STALE-POLICY"
	CodeAuthRoleMissing       = "AUTH-ROLE-MISSING"
	CodeAuthUnknownApprover   = "AUTH-UNKNOWN-APPROVER"
	CodeAuthWrongChange       = "AUTH-WRONG-CHANGE"
	CodeAuthDecisionInvalid   = "AUTH-DECISION-INVALID"
	CodeSodApproverIsProducer = "SOD-APPROVER-IS-PRODUCER"
	// CodeSodApproverIsAuthor: the approver's platform id is one of the CI-supplied subject.actors.
	CodeSodApproverIsAuthor = "SOD-APPROVER-IS-AUTHOR"
)
