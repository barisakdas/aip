package govern

import "time"

// Phase is the evaluation phase of a request.
type Phase string

// Phases.
const (
	PhaseDesign Phase = "design"
	PhaseMerge  Phase = "merge"
)

// Tier is a risk tier.
type Tier string

// Tiers, lowest first.
const (
	TierLow    Tier = "low"
	TierMedium Tier = "medium"
	TierHigh   Tier = "high"
)

// Gate modes, stage subjects, actor kinds and approval decisions.
const (
	ModeAuto  = "auto"
	ModeHuman = "human"

	SubjectDeliverable = "deliverable"
	SubjectTree        = "tree"

	KindHuman = "human"
	KindAgent = "agent"

	DecisionApprove = "approve"
	DecisionReject  = "reject"

	// RiskOverrideGate is the reserved gate id of a risk override approval (§2.3).
	RiskOverrideGate = "risk-override"
)

var tiers = []Tier{TierLow, TierMedium, TierHigh}

// rank orders tiers; an unknown tier ranks 0.
func rank(t Tier) int {
	switch t {
	case TierLow:
		return 1
	case TierMedium:
		return 2
	case TierHigh:
		return 3
	}
	return 0
}

func maxTier(a, b Tier) Tier {
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// PerTierMode holds a gate mode ("auto" or "human") per tier.
type PerTierMode struct{ Low, Medium, High string }

// At returns the mode for t; "" for an unknown tier.
func (m PerTierMode) At(t Tier) string {
	switch t {
	case TierLow:
		return m.Low
	case TierMedium:
		return m.Medium
	case TierHigh:
		return m.High
	}
	return ""
}

// PerTierInt holds an approval count per tier.
type PerTierInt struct{ Low, Medium, High int }

// At returns the count for t; 0 for an unknown tier.
func (m PerTierInt) At(t Tier) int {
	switch t {
	case TierLow:
		return m.Low
	case TierMedium:
		return m.Medium
	case TierHigh:
		return m.High
	}
	return 0
}

// PerTierList holds check ids per tier.
type PerTierList struct{ Low, Medium, High []string }

// At returns the list for t; nil for an unknown tier.
func (m PerTierList) At(t Tier) []string {
	switch t {
	case TierLow:
		return m.Low
	case TierMedium:
		return m.Medium
	case TierHigh:
		return m.High
	}
	return nil
}

// Persona mirrors a g1-policy-1 persona.
type Persona struct {
	ID, Title, Purpose string
	Fills              []string // "human" | "agent"
	Sources            []string // source ids
	Tools              []string
	EscalatesTo        string // persona id, "human" or ""
}

// Source mirrors a g1-policy-1 context source.
type Source struct {
	ID, System, Transport, Access, AuthorityClass string
	MandatoryFor                                  []string // persona ids
}

// Check mirrors a g1-policy-1 check declaration.
type Check struct{ ID string }

// Gate is a stage gate.
type Gate struct {
	ID            string
	Mode          PerTierMode
	ApproverRoles []string
	MinApprovals  PerTierInt
}

// Stage mirrors a g1-policy-1 stage.
type Stage struct {
	ID, Persona    string
	DependsOn      []string
	Subject        string // "deliverable" | "tree"
	Reviews        []string
	RequiredChecks PerTierList
	Gate           Gate
}

// FinalGate is the merge gate. Mode may stay empty; when set it must be "human" in every tier.
type FinalGate struct {
	ID            string
	Mode          PerTierMode
	ApproverRoles []string
	MinApprovals  PerTierInt
}

// RiskRule raises the tier of every changed path matching one of Paths.
type RiskRule struct {
	ID    string
	Tier  Tier
	Paths []string
}

// RiskPolicy mirrors the g1-policy-1 risk object.
type RiskPolicy struct {
	Default          Tier
	Rules            []RiskRule
	OverrideRoles    []string
	PolicyOwnerRoles []string
}

// Approver is a trusted human approver. Signature verification is the authority verifier's concern;
// PublicKeys carries the canonical base64 key strings only so that the floors can refuse one key
// registered twice (POL-FLOOR-DUPLICATE-KEY).
type Approver struct {
	ID          string
	Roles       []string
	PlatformIDs []string
	PublicKeys  []string
}

// Adapter is an agent adapter file that must carry the policy digest.
type Adapter struct{ Path string }

// Policy mirrors g1-policy-1. A nil FinalGate means the document had none.
type Policy struct {
	SchemaVersion  string
	PolicyID       string
	Revision       int64
	Personas       []Persona
	Sources        []Source
	Checks         []Check
	Stages         []Stage
	FinalGate      *FinalGate
	Risk           RiskPolicy
	ProtectedPaths []string
	Approvers      []Approver
	Adapters       []Adapter
	// ApprovalMaxAgeDays is the optional approvalMaxAgeDays (1..365); 0 means absent, see MaxApprovalAgeDays.
	ApprovalMaxAgeDays int
	// Lifecycle is the optional lifecycle object (§2.7); zero values mean the defaults.
	Lifecycle Lifecycle
}

// Lifecycle mirrors the optional g1-policy-1 lifecycle object. A zero field means absent; the effective
// values come from the methods below.
type Lifecycle struct {
	MaxReturns    int    // 1..20, default DefaultMaxReturns
	ClaimTTLHours int    // 1..720, default DefaultClaimTTLHours
	Sequencing    string // "recorded" (default) | "strict"
}

// Lifecycle defaults (§2.7).
const (
	DefaultMaxReturns    = 3
	DefaultClaimTTLHours = 72
)

// EffectiveMaxReturns is lifecycle.maxReturns or its default.
func (l Lifecycle) EffectiveMaxReturns() int {
	if l.MaxReturns == 0 {
		return DefaultMaxReturns
	}
	return l.MaxReturns
}

// EffectiveClaimTTLHours is lifecycle.claimTtlHours or its default.
func (l Lifecycle) EffectiveClaimTTLHours() int {
	if l.ClaimTTLHours == 0 {
		return DefaultClaimTTLHours
	}
	return l.ClaimTTLHours
}

// EffectiveSequencing is lifecycle.sequencing or "recorded".
func (l Lifecycle) EffectiveSequencing() string {
	if l.Sequencing == "" {
		return SequencingRecorded
	}
	return l.Sequencing
}

// DefaultApprovalMaxAgeDays applies when the policy sets no approvalMaxAgeDays.
const DefaultApprovalMaxAgeDays = 30

// MaxApprovalAgeDays is the effective maximum approval lifetime in days.
func (p *Policy) MaxApprovalAgeDays() int {
	if p.ApprovalMaxAgeDays == 0 {
		return DefaultApprovalMaxAgeDays
	}
	return p.ApprovalMaxAgeDays
}

// Actor is a requester, producer or resolver.
type Actor struct {
	Kind, ID, Tool string
}

// Deliverable is a stage deliverable; Path is relative to the change directory.
type Deliverable struct{ Path, SHA256 string }

// SourceCitation is a source cited by a stage.
type SourceCitation struct{ SourceID, Version, SHA256 string }

// ChangeStage is one stage entry of a change record.
type ChangeStage struct {
	Stage       string
	Producer    Actor
	Deliverable Deliverable
	Sources     []SourceCitation
	Escalate    bool
	CreatedAt   string
}

// Decision is one decision log entry.
type Decision struct {
	ID, Kind, Stage, Text, Status string
	ResolvedBy                    *Actor
	Resolution                    string
}

// PolicyRef is the policy a change record claims to follow.
type PolicyRef struct {
	PolicyID string
	Revision int64
	SHA256   string
}

// RiskOverride is a requested lower tier (§4 step 5).
type RiskOverride struct {
	Tier   Tier
	Reason string
}

// Change mirrors g1-change-1. DeclaredRisk is "" when absent.
type Change struct {
	SchemaVersion string
	ChangeID      string
	Title         string
	Requester     Actor
	Policy        PolicyRef
	DeclaredRisk  Tier
	RiskOverride  *RiskOverride
	Stages        []ChangeStage
	Decisions     []Decision
	// Events is the lifecycle event log (§2.7), oldest first.
	Events []Event
}

// Event is one lifecycle event of the change record (§2.7). Optional fields are empty when absent.
type Event struct {
	Seq               int64
	Type              string // claim | handoff | release | submit | return | reopen
	Stage             string
	Actor             Actor
	At                string
	To                *Actor // handoff only
	Target            string // return only
	Reason            string // required for handoff, release, return, reopen
	DeliverableSHA256 string // submit only
	Prev              string // SHA-256 of the previous event's canonical line; 64 zeros for seq 1
}

// ChangedPath is one entry of the supplied diff.
type ChangedPath struct{ Status, Path string }

// Commit is one commit of the pull request with the paths it changed against its first parent.
type Commit struct {
	Commit       string
	ChangedPaths []ChangedPath
}

// Subject mirrors g1-subject-1.
type Subject struct {
	SchemaVersion string
	BaseCommit    string
	HeadCommit    string
	HeadTree      string
	// ContentTree is the tree of the head commit with only the approval files
	// .ai/changes/<one segment>/approvals/<name>.json removed. Tree-bound subjects bind it instead of
	// headCommit/headTree, so committing an approval does not make it stale.
	ContentTree  string
	Dirty        bool
	ChangedPaths []ChangedPath
	// Actors are authenticated contributor platform IDs supplied by trusted CI.
	// An approver holding one of them cannot count on any gate of the change.
	Actors []string
	// Commits are every commit of the pull request, oldest first; the last one is HeadCommit (§2.4, §2.7).
	Commits []Commit
}

// CheckResult is one supplied check outcome.
type CheckResult struct{ CheckID, Outcome string }

// Checks mirrors g1-checks-1.
type Checks struct {
	SchemaVersion string
	HeadTree      string
	Results       []CheckResult
}

// Approval is an approval that the authority verifier already accepted (known approver, valid signature or
// attestation, right change, inside its validity window). govern still checks gate, digests, role and separation.
// Ref names the approval in findings (for example its file name); ApproverID is used when Ref is empty.
type Approval struct {
	ApproverID, GateID, Decision, SubjectDigest, PolicyDigest, Source, Ref string
}

// FileState is the actual state of a file. SHA256 is lowercase hex.
type FileState struct {
	Exists bool
	SHA256 string
}

// Finding is one reason code with its location; unused fields are empty.
type Finding struct {
	Code   string `json:"code"`
	GateID string `json:"gateId,omitempty"`
	Stage  string `json:"stage,omitempty"`
	Path   string `json:"path,omitempty"`
	Ref    string `json:"ref,omitempty"`
	// Detail says which rule a finding broke, as one value of a closed set: LIF-EVENT-INVALID carries
	// a Detail* value (§2.7), ADP-STALE carries DetailHeadPolicy when the pull request changes the policy.
	Detail string `json:"detail,omitempty"`
}

// Input is everything Evaluate and SubjectDigests read. See doc.go for the caller's obligations.
type Input struct {
	Phase        Phase
	Policy       *Policy
	PolicyPath   string // repository-relative path of the policy file (implicitly protected, floor 6)
	PolicyDigest string
	Change       *Change
	Subject      *Subject // nil in design phase
	Checks       *Checks  // nil in design phase
	Approvals    []Approval
	Deliverables map[string]FileState // keyed by stage id
	Adapters     map[string]FileState // keyed by adapter path; SHA256 carries the digest on the aip-policy-digest: line
	// HeadPolicy is the policy file as it is in the change's own checkout (repoRoot) at PolicyPath, merge
	// phase only: SHA256 is the digest of its bytes; they are never parsed. When the pull request changes
	// that path (not a delete), the adapters must carry this digest instead of PolicyDigest (§5 step 9).
	HeadPolicy FileState
	Rejected   []Finding // findings the authority verifier produced (AUTH-*); reported, never counted
	// ChangeDir is the change directory relative to repoRoot (merge phase), POSIX form. When set it must be
	// exactly .ai/changes/<changeId>; govern always uses that location for the change-record and foreign-record
	// rules of §4 step 0.
	ChangeDir string
	// Parents are the trusted parent policy layers (§2.6), most general first. Policy stays the only
	// policy evaluated; each parent is only compared with it (CheckLayers) and bound by the final gate.
	Parents []ParentPolicy
	// Now is the request time. The lifecycle (§2.7) refuses events later than Now plus EventClockSkew and
	// reports a claim older than lifecycle.claimTtlHours as stale. It must be set.
	Now time.Time
}

// MaxParentPolicies bounds Input.Parents (request parentPolicies maxItems).
const MaxParentPolicies = 8

// ParentPolicy is one parent policy layer and the SHA-256 of its exact file bytes.
type ParentPolicy struct {
	Policy *Policy
	SHA256 string
}
