package govern

// Result values and gate statuses (§7).
const (
	ResultPass    = "pass"
	ResultBlocked = "blocked"

	StatusPassed       = "passed"
	StatusBlocked      = "blocked"
	StatusNotEvaluated = "not-evaluated"

	Coverage = "g1-candidate"
	Inputs   = "supplied"
)

// Override outcomes reported in RiskResult.Override.
const (
	OverrideApplied      = "applied"
	OverrideNotLowering  = "not-lowering"
	OverrideRefused      = "refused"
	OverrideUnauthorized = "unauthorized"
)

// PathRisk is the tier of one changed path and the rule ids that set it. Protected marks a protected path
// (protectedPaths, the policy file or an adapter), which forces high.
type PathRisk struct {
	Path      string   `json:"path"`
	Tier      Tier     `json:"tier"`
	Rules     []string `json:"rules"`
	Protected bool     `json:"protected,omitempty"`
	// ChangeRecord marks a path inside this change's own directory; it sets no tier (Tier is empty).
	ChangeRecord bool `json:"changeRecord,omitempty"`
}

// RiskResult is the effective tier (§4). Computed is the tier before a risk override; Override is one of
// the Override* values when the change requests one.
type RiskResult struct {
	Tier         Tier       `json:"tier"`
	PolicyChange bool       `json:"policyChange"`
	Computed     Tier       `json:"computed,omitempty"`
	Override     string     `json:"override,omitempty"`
	Paths        []PathRisk `json:"paths"`
}

// GateResult is the outcome of one gate. Approvals counts distinct counting approvers.
type GateResult struct {
	GateID    string `json:"gateId"`
	Stage     string `json:"stage,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Status    string `json:"status"`
	Approvals int    `json:"approvals"`
	Required  int    `json:"required"`
	// Returns counts how often the stage was returned (§2.7); omitted when 0.
	Returns int      `json:"returns,omitempty"`
	Codes   []string `json:"codes"`
}

// PolicyLayer names one policy layer of an evaluation (§2.6).
type PolicyLayer struct {
	PolicyID string `json:"policyId"`
	Revision int64  `json:"revision"`
	SHA256   string `json:"sha256"`
}

// Layers lists the parent layers in order and the effective policy last; a layer whose policy is
// missing is left out. It never returns nil.
func Layers(in Input) []PolicyLayer {
	out := []PolicyLayer{}
	for _, lp := range in.Parents {
		if lp.Policy != nil {
			out = append(out, PolicyLayer{PolicyID: lp.Policy.PolicyID, Revision: lp.Policy.Revision, SHA256: lp.SHA256})
		}
	}
	if in.Policy != nil {
		out = append(out, PolicyLayer{PolicyID: in.Policy.PolicyID, Revision: in.Policy.Revision, SHA256: in.PolicyDigest})
	}
	return out
}

// Result mirrors §7. Codes and Findings are blocking: Result is "pass" exactly when both are empty.
// Notices are approvals that did not count (including the authority verifier's Rejected findings); they
// never block by themselves.
type Result struct {
	Result       string        `json:"result"`
	Phase        Phase         `json:"phase"`
	Coverage     string        `json:"coverage"`
	Inputs       string        `json:"inputs"`
	ChangeID     string        `json:"changeId"`
	PolicyDigest string        `json:"policyDigest"`
	PolicyLayers []PolicyLayer `json:"policyLayers"`
	Risk         RiskResult    `json:"risk"`
	Gates        []GateResult  `json:"gates"`
	Codes        []string      `json:"codes"`
	Findings     []Finding     `json:"findings"`
	Notices      []Finding     `json:"notices"`
}

func codesOf(fs []Finding) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, f := range normalize(fs) {
		if !seen[f.Code] {
			seen[f.Code] = true
			out = append(out, f.Code)
		}
	}
	return out
}

func baseResult(in Input) Result {
	r := Result{
		Result: ResultBlocked, Phase: in.Phase, Coverage: Coverage, Inputs: Inputs,
		PolicyDigest: in.PolicyDigest, PolicyLayers: Layers(in),
		Risk:  RiskResult{Paths: []PathRisk{}},
		Gates: []GateResult{}, Codes: []string{}, Findings: []Finding{}, Notices: []Finding{},
	}
	if in.Change != nil {
		r.ChangeID = in.Change.ChangeID
	}
	return r
}

// stopped reports a result that ended before semantic evaluation.
func stopped(in Input, fs []Finding) Result {
	r := baseResult(in)
	r.Findings = normalize(fs)
	r.Codes = codesOf(r.Findings)
	r.Notices = normalize(in.Rejected)
	return r
}
