package govern

import "testing"

func TestReferencePolicyPassesFloors(t *testing.T) {
	if fs := ValidatePolicy(refPolicy(), testPolicyPath); len(fs) != 0 {
		t.Fatalf("floors: %v", fs)
	}
	if fs := ValidatePolicy(nil, testPolicyPath); len(fs) != 1 || fs[0].Code != CodeInPolicyMissing {
		t.Fatalf("nil policy: %v", fs)
	}
}

// §10.18 and every floor of §2.1.
func TestFloors(t *testing.T) {
	cases := []struct {
		name       string
		mutate     func(*Policy)
		policyPath string
		code       string
	}{
		{"bad id", func(p *Policy) { p.Personas[0].ID = "Tech Lead" }, "", CodeFloorID},
		{"duplicate persona", func(p *Policy) { p.Personas[1].ID = "tech-lead" }, "", CodeFloorDuplicate},
		{"duplicate gate", func(p *Policy) { p.Stages[1].Gate.ID = "g-analysis" }, "", CodeFloorDuplicate},
		{"final gate reuses stage gate", func(p *Policy) { p.FinalGate.ID = "g-review" }, "", CodeFloorDuplicate},
		{"reserved gate", func(p *Policy) { p.Stages[0].Gate.ID = RiskOverrideGate }, "", CodeFloorDuplicate},
		{"duplicate platform id", func(p *Policy) { p.Approvers[1].PlatformIDs = []string{"github:ayse"} }, "", CodeFloorDuplicate},
		{"empty platform id", func(p *Policy) { p.Approvers[1].PlatformIDs = []string{""} }, "", CodeFloorDuplicate},
		{"unknown persona", func(p *Policy) { p.Stages[0].Persona = "nobody" }, "", CodeFloorReference},
		{"unknown dependency", func(p *Policy) { p.Stages[1].DependsOn = []string{"nothing"} }, "", CodeFloorReference},
		{"self review", func(p *Policy) { p.Stages[3].Reviews = []string{"review"} }, "", CodeFloorReference},
		{"unknown check", func(p *Policy) { p.Stages[2].RequiredChecks.High = []string{"fuzz"} }, "", CodeFloorReference},
		{"unknown persona source", func(p *Policy) { p.Personas[0].Sources = []string{"wiki"} }, "", CodeFloorReference},
		{"unknown mandatory persona", func(p *Policy) { p.Sources[0].MandatoryFor = []string{"ghost"} }, "", CodeFloorReference},
		{"unknown escalation", func(p *Policy) { p.Personas[0].EscalatesTo = "ghost" }, "", CodeFloorReference},
		{"cycle", func(p *Policy) { p.Stages[0].DependsOn = []string{"security"} }, "", CodeFloorCycle},
		{"self dependency", func(p *Policy) { p.Stages[0].DependsOn = []string{"analysis"} }, "", CodeFloorCycle},
		{"no stage", func(p *Policy) { p.Stages = nil }, "", CodeFloorNoStage},
		{"no final gate", func(p *Policy) { p.FinalGate = nil }, "", CodeFloorFinalGate},
		{"final gate without id", func(p *Policy) { p.FinalGate.ID = "" }, "", CodeFloorFinalGate},
		{"final gate auto", func(p *Policy) { p.FinalGate.Mode = PerTierMode{ModeAuto, ModeHuman, ModeHuman} }, "", CodeFloorFinalGate},
		{"final gate zero approvals", func(p *Policy) { p.FinalGate.MinApprovals.Low = 0 }, "", CodeFloorFinalGate},
		{"final gate no roles", func(p *Policy) { p.FinalGate.ApproverRoles = nil }, "", CodeFloorNoApprover},
		{"risk default low", func(p *Policy) { p.Risk.Default = TierLow }, "", CodeFloorRiskDefault},
		{"risk default empty", func(p *Policy) { p.Risk.Default = "" }, "", CodeFloorRiskDefault},
		{"unreviewed producer", func(p *Policy) {
			for i := range p.Stages {
				p.Stages[i].Reviews = nil
			}
		}, "", CodeFloorUnreviewed},
		{"human gate no roles", func(p *Policy) { p.Stages[3].Gate.ApproverRoles = nil }, "", CodeFloorNoApprover},
		{"human gate role unheld", func(p *Policy) { p.Stages[3].Gate.ApproverRoles = []string{"nobody-has-this"} }, "", CodeFloorNoApprover},
		{"override roles empty", func(p *Policy) { p.Risk.OverrideRoles = nil }, "", CodeFloorNoApprover},
		{"policy owner unheld", func(p *Policy) { p.Risk.PolicyOwnerRoles = []string{"ceo"} }, "", CodeFloorNoApprover},
		{"policy path invalid", func(p *Policy) {}, "../policy.yaml", CodeFloorPath},
		{"policy path empty", func(p *Policy) {}, "-", CodeFloorPath},
		{"adapter path invalid", func(p *Policy) { p.Adapters[0].Path = "/AGENTS.md" }, "", CodeFloorPath},
		{"protected pattern invalid", func(p *Policy) { p.ProtectedPaths = []string{"a\\b"} }, "", CodeFloorPath},
		{"rule pattern invalid", func(p *Policy) { p.Risk.Rules[0].Paths = []string{"src/**auth"} }, "", CodeFloorPath},
		{"rule without paths", func(p *Policy) { p.Risk.Rules[0].Paths = nil }, "", CodeFloorPath},
		{"approvals decrease", func(p *Policy) { p.Stages[1].Gate.MinApprovals = PerTierInt{1, 2, 1} }, "", CodeFloorMonotonic},
		{"final approvals decrease", func(p *Policy) { p.FinalGate.MinApprovals = PerTierInt{2, 1, 2} }, "", CodeFloorMonotonic},
		{"mode human then auto", func(p *Policy) { p.Stages[1].Gate.Mode = PerTierMode{ModeHuman, ModeAuto, ModeHuman} }, "", CodeFloorMonotonic},
		{"bad mode", func(p *Policy) { p.Stages[1].Gate.Mode.Low = "manual" }, "", CodeFloorValue},
		{"negative approvals", func(p *Policy) { p.Stages[2].Gate.MinApprovals = PerTierInt{-1, 0, 0} }, "", CodeFloorValue},
		{"bad subject", func(p *Policy) { p.Stages[0].Subject = "code" }, "", CodeFloorValue},
		{"bad fills", func(p *Policy) { p.Personas[0].Fills = []string{"robot"} }, "", CodeFloorValue},
		{"empty fills", func(p *Policy) { p.Personas[0].Fills = nil }, "", CodeFloorValue},
		{"bad rule tier", func(p *Policy) { p.Risk.Rules[0].Tier = "severe" }, "", CodeFloorValue},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := refPolicy()
			c.mutate(p)
			path := testPolicyPath
			if c.policyPath == "-" {
				path = ""
			} else if c.policyPath != "" {
				path = c.policyPath
			}
			fs := ValidatePolicy(p, path)
			found := false
			for _, f := range fs {
				found = found || f.Code == c.code
			}
			if !found {
				t.Fatalf("want %s, got %v", c.code, fs)
			}
			// Floor findings stop Evaluate before any semantic rule.
			in := approvedInput(t, TierMedium)
			in.Policy, in.PolicyPath = p, path
			r := Evaluate(in)
			if r.Result != ResultBlocked || !hasCode(r, c.code) || len(r.Gates) != 0 {
				t.Fatalf("Evaluate did not stop on floor: %s", mustJSON(t, r))
			}
		})
	}
}
