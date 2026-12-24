package govern

import (
	"strings"
	"testing"
)

// §2.6: every no-weakening clause, once weakened (one finding naming the element) and once kept or
// strengthened (no finding).
func TestCheckLayersClauses(t *testing.T) {
	cases := []struct {
		name string
		mut  func(p, c *Policy)
		want string // "" = not weakened
	}{
		{"identical", func(p, c *Policy) {}, ""},
		{"persona removed", func(p, c *Policy) { c.Personas = c.Personas[:4] }, "persona:security"},
		{"persona added", func(p, c *Policy) { c.Personas = append(c.Personas, Persona{ID: "writer", Fills: []string{KindAgent}}) }, ""},
		{"persona fills widened", func(p, c *Policy) { p.Personas[0].Fills = []string{KindHuman} }, "persona:tech-lead.fills"},
		{"persona fills narrowed", func(p, c *Policy) { c.Personas[0].Fills = []string{KindHuman} }, ""},
		{"persona parent source not allowed", func(p, c *Policy) { c.Personas[2].Sources = []string{"jira"} }, "persona:developer.sources"},
		{"persona child-only source", func(p, c *Policy) {
			c.Sources = append(c.Sources, Source{ID: "wiki", System: "wiki", Transport: "manual", Access: "read", AuthorityClass: "reference"})
			c.Personas[2].Sources = []string{"wiki"}
		}, ""},
		{"persona source narrowed", func(p, c *Policy) { c.Personas[1].Sources = []string{"confluence-arch"} }, ""},
		{"source removed", func(p, c *Policy) { c.Sources = c.Sources[:1] }, "source:jira"},
		{"source transport changed", func(p, c *Policy) { c.Sources[0].Transport = "manual" }, "source:confluence-arch"},
		{"source system changed", func(p, c *Policy) { c.Sources[0].System = "notion" }, "source:confluence-arch"},
		{"source authority class changed", func(p, c *Policy) { c.Sources[0].AuthorityClass = "advisory" }, "source:confluence-arch"},
		{"source mandatoryFor dropped", func(p, c *Policy) { c.Sources[0].MandatoryFor = nil }, "source:confluence-arch.mandatoryFor"},
		{"source mandatoryFor added", func(p, c *Policy) { c.Sources[1].MandatoryFor = []string{"tech-lead"} }, ""},
		{"check removed", func(p, c *Policy) { c.Checks = c.Checks[:2] }, "check:sast"},
		{"check added", func(p, c *Policy) { c.Checks = append(c.Checks, Check{ID: "e2e"}) }, ""},
		{"stage removed", func(p, c *Policy) { c.Stages = c.Stages[:5] }, "stage:security"},
		{"stage added", func(p, c *Policy) {
			c.Stages = append(c.Stages, Stage{ID: "docs", Persona: "qa", Subject: SubjectDeliverable, Gate: Gate{ID: "g-docs", Mode: PerTierMode{ModeAuto, ModeAuto, ModeAuto}}})
		}, ""},
		{"stage persona changed", func(p, c *Policy) { c.Stages[0].Persona = "architect" }, "stage:analysis.persona"},
		{"stage subject changed", func(p, c *Policy) { c.Stages[3].Subject = SubjectDeliverable }, "stage:review.subject"},
		{"stage dependsOn dropped", func(p, c *Policy) { c.Stages[1].DependsOn = nil }, "stage:design.dependsOn"},
		{"stage dependsOn added", func(p, c *Policy) { c.Stages[2].DependsOn = []string{"design", "analysis"} }, ""},
		{"stage reviews dropped", func(p, c *Policy) { c.Stages[4].Reviews = nil }, "stage:qa.reviews"},
		{"stage reviews added", func(p, c *Policy) { c.Stages[5].Reviews = []string{"develop", "qa"} }, ""},
		{"required check dropped", func(p, c *Policy) { c.Stages[2].RequiredChecks.High = []string{"unit-tests", "lint"} },
			"stage:develop.requiredChecks.high"},
		{"required check added", func(p, c *Policy) { c.Stages[2].RequiredChecks.Low = []string{"unit-tests", "lint"} }, ""},
		{"gate mode human to auto", func(p, c *Policy) { c.Stages[1].Gate.Mode.Medium = ModeAuto }, "stage:design.gate.mode.medium"},
		{"gate mode auto to human", func(p, c *Policy) { c.Stages[0].Gate.Mode = PerTierMode{ModeHuman, ModeHuman, ModeHuman} }, ""},
		{"gate minApprovals lowered", func(p, c *Policy) { c.Stages[1].Gate.MinApprovals.High = 1 }, "stage:design.gate.minApprovals.high"},
		{"gate minApprovals raised", func(p, c *Policy) { c.Stages[1].Gate.MinApprovals.High = 3 }, ""},
		{"gate roles widened", func(p, c *Policy) { c.Stages[1].Gate.ApproverRoles = []string{"design-authority", "code-authority"} },
			"stage:design.gate.approverRoles"},
		{"gate roles narrowed", func(p, c *Policy) { p.Stages[1].Gate.ApproverRoles = []string{"design-authority", "code-authority"} }, ""},
		{"gate roles where the parent names none", func(p, c *Policy) {
			c.Stages[2].Gate.Mode = PerTierMode{ModeHuman, ModeHuman, ModeHuman}
			c.Stages[2].Gate.ApproverRoles = []string{"code-authority"}
		}, ""},
		{"final minApprovals lowered", func(p, c *Policy) { c.FinalGate.MinApprovals.High = 1 }, "finalGate.minApprovals.high"},
		{"final minApprovals raised", func(p, c *Policy) { c.FinalGate.MinApprovals.Low = 2; c.FinalGate.MinApprovals.Medium = 2 }, ""},
		{"final roles widened", func(p, c *Policy) { c.FinalGate.ApproverRoles = []string{"change-authority", "code-authority"} },
			"finalGate.approverRoles"},
		{"final missing", func(p, c *Policy) { c.FinalGate = nil }, "finalGate"},
		{"risk default lowered", func(p, c *Policy) { p.Risk.Default = TierHigh }, "risk.default"},
		{"risk default raised", func(p, c *Policy) { c.Risk.Default = TierHigh }, ""},
		{"rule removed", func(p, c *Policy) { c.Risk.Rules = c.Risk.Rules[:1] }, "rule:docs"},
		{"rule added", func(p, c *Policy) {
			c.Risk.Rules = append(c.Risk.Rules, RiskRule{ID: "infra", Tier: TierHigh, Paths: []string{"infra/"}})
		}, ""},
		{"rule added below the parent default", func(p, c *Policy) {
			c.Risk.Rules = append(c.Risk.Rules, RiskRule{ID: "everything", Tier: TierLow, Paths: []string{"**"}})
		}, "rule:everything.tier"},
		{"rule tier lowered", func(p, c *Policy) { c.Risk.Rules[0].Tier = TierMedium }, "rule:auth-code.tier"},
		{"rule tier raised", func(p, c *Policy) { c.Risk.Rules[1].Tier = TierMedium }, ""},
		{"rule paths dropped", func(p, c *Policy) { c.Risk.Rules[0].Paths = []string{"src/auth/"} }, "rule:auth-code.paths"},
		{"rule paths added", func(p, c *Policy) { c.Risk.Rules[1].Paths = []string{"docs/", "**/*.md"} }, ""},
		{"protected path removed", func(p, c *Policy) { c.ProtectedPaths = []string{".ai/standards/"} }, "protectedPaths:.github/workflows/"},
		{"protected path added", func(p, c *Policy) { c.ProtectedPaths = append(c.ProtectedPaths, "CODEOWNERS") }, ""},
		{"override roles widened", func(p, c *Policy) { c.Risk.OverrideRoles = []string{"risk-authority", "design-authority"} },
			"risk.overrideRoles"},
		{"policy owner roles widened", func(p, c *Policy) { c.Risk.PolicyOwnerRoles = []string{"policy-owner", "change-authority"} },
			"risk.policyOwnerRoles"},
		{"policy owner roles narrowed", func(p, c *Policy) { p.Risk.PolicyOwnerRoles = []string{"policy-owner", "change-authority"} }, ""},
		{"approval max age raised", func(p, c *Policy) { p.ApprovalMaxAgeDays = 14 }, "approvalMaxAgeDays"},
		{"approval max age lowered", func(p, c *Policy) { c.ApprovalMaxAgeDays = 7 }, ""},
		{"adapter removed", func(p, c *Policy) { c.Adapters = c.Adapters[:1] }, "adapter:CLAUDE.md"},
		{"adapter added", func(p, c *Policy) { c.Adapters = append(c.Adapters, Adapter{Path: "GEMINI.md"}) }, ""},
		{"approver added with a parent role", func(p, c *Policy) {
			c.Approvers = append(c.Approvers, Approver{ID: "erol", Roles: []string{"design-authority"}, PlatformIDs: []string{"github:erol"}})
		}, "approver:erol"},
		{"approver added with a child-only role", func(p, c *Policy) {
			c.Approvers = append(c.Approvers, Approver{ID: "erol", Roles: []string{"auditor"}, PlatformIDs: []string{"github:erol"}})
		}, ""},
		{"approver platform id changed", func(p, c *Policy) { c.Approvers[0].PlatformIDs = []string{"github:someone"} }, "approver:ayse"},
		{"approver key changed", func(p, c *Policy) {
			p.Approvers[0].PublicKeys = []string{"key-a"}
			c.Approvers[0].PublicKeys = []string{"key-b"}
		}, "approver:ayse"},
		{"approver granted a parent role", func(p, c *Policy) { c.Approvers[1].Roles = append(c.Approvers[1].Roles, "policy-owner") }, "approver:burak"},
		{"approver dropped", func(p, c *Policy) { c.Approvers = c.Approvers[:3] }, ""},
		{"parent without approvers", func(p, c *Policy) {
			p.Approvers = nil
			c.Approvers = append(c.Approvers, Approver{ID: "erol", Roles: []string{"design-authority"}, PlatformIDs: []string{"github:erol"}})
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, c := refPolicy(), refPolicy()
			tc.mut(p, c)
			got := CheckLayers(p, c)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected findings %v", got)
				}
				return
			}
			if len(got) != 1 || got[0] != (Finding{Code: CodePolLayerWeakened, Ref: tc.want}) {
				t.Fatalf("findings %v, want one %s ref=%s", got, CodePolLayerWeakened, tc.want)
			}
		})
	}
	if fs := CheckLayers(nil, refPolicy()); len(fs) != 1 || fs[0].Code != CodeInLayerInvalid {
		t.Fatalf("nil parent: %v", fs)
	}
}

// §2.6 in Evaluate: a weakened layer stops evaluation like a floor; a kept layer is listed and bound by
// the final gate subject only.
func TestEvaluateLayers(t *testing.T) {
	parent := refPolicy()
	parent.PolicyID, parent.Revision = "acme-organization", 7
	parent.Approvers = nil
	layer := ParentPolicy{Policy: parent, SHA256: hexSum("organization policy")}

	in := approvedInput(t, TierMedium)
	in.Parents = []ParentPolicy{layer}
	r := Evaluate(in)
	requireCodes(t, r, CodeGateApprovalsMissing)
	if !hasNotice(r, CodeAuthStaleSubject, "g-final") || hasNotice(r, CodeAuthStaleSubject, "g-design") {
		t.Fatalf("a layer must change the final subject only: %v", r.Notices)
	}
	in = refInput(TierMedium, "x")
	in.Parents = []ParentPolicy{layer}
	approve(t, &in, approvalPlan[TierMedium])
	r = Evaluate(in)
	requirePass(t, r)
	want := []PolicyLayer{{"acme-organization", 7, layer.SHA256}, {"acme-governance", 3, testPolicyDigest}}
	if len(r.PolicyLayers) != 2 || r.PolicyLayers[0] != want[0] || r.PolicyLayers[1] != want[1] {
		t.Fatalf("policyLayers %v", r.PolicyLayers)
	}

	// Weakened: the organization asks for three final approvals at high risk.
	weak := refPolicy()
	weak.FinalGate.MinApprovals.High = 3
	in.Parents = []ParentPolicy{layer, {Policy: weak, SHA256: hexSum("domain policy")}}
	r = Evaluate(in)
	requireCodes(t, r, CodePolLayerWeakened)
	if len(r.Gates) != 0 || len(r.Codes) != 1 || !hasFinding(r, Finding{Code: CodePolLayerWeakened, Ref: "layer:1/finalGate.minApprovals.high"}) {
		t.Fatalf("weakened layer: %s", mustJSON(t, r))
	}
	if d, fs := SubjectDigests(in); len(d) != 0 || len(fs) != 1 || fs[0].Code != CodePolLayerWeakened {
		t.Fatalf("subject digests on a weakened layer: %v %v", d, fs)
	}

	for _, bad := range [][]ParentPolicy{
		{{Policy: nil, SHA256: layer.SHA256}},
		{{Policy: parent, SHA256: "x"}},
		make([]ParentPolicy, MaxParentPolicies+1),
	} {
		in.Parents = bad
		if r := Evaluate(in); !hasCode(r, CodeInLayerInvalid) || len(r.Gates) != 0 {
			t.Fatalf("invalid layer accepted: %s", mustJSON(t, r))
		}
	}
}

// §5 step 4: the change must add its own change file; a reused (already merged) change record blocks.
func TestChangeRecordMustBeNew(t *testing.T) {
	requirePass(t, Evaluate(approvedInput(t, TierMedium)))
	without := func(in *Input) {
		var keep []ChangedPath
		for _, p := range in.Subject.ChangedPaths {
			if p.Path != testChangeFile {
				keep = append(keep, p)
			}
		}
		in.Subject.ChangedPaths = keep
	}
	for name, mut := range map[string]func(*Input){
		"absent": without,
		"modified": func(in *Input) {
			without(in)
			in.Subject.ChangedPaths = append(in.Subject.ChangedPaths, ChangedPath{Status: "M", Path: testChangeFile})
		},
		"renamed format": func(in *Input) {
			without(in)
			in.Subject.ChangedPaths = append(in.Subject.ChangedPaths, ChangedPath{Status: "D", Path: testChangeFile},
				ChangedPath{Status: "A", Path: strings.TrimSuffix(testChangeFile, ".yaml") + ".json"})
		},
		"another change's file": func(in *Input) {
			without(in)
			in.Subject.ChangedPaths = append(in.Subject.ChangedPaths, ChangedPath{Status: "A", Path: ".ai/changes/chg-0002/change.yaml"})
		},
	} {
		in := approvedInput(t, TierMedium)
		mut(&in)
		r := Evaluate(in)
		if !hasFinding(r, Finding{Code: CodeChgRecordNotNew, Path: ".ai/changes/chg-0001"}) {
			t.Fatalf("%s: %s", name, mustJSON(t, r))
		}
	}
	// Any of the three change file names, added, satisfies the rule; design phase has no diff.
	in := approvedInput(t, TierMedium)
	without(&in)
	in.Subject.ChangedPaths = append(in.Subject.ChangedPaths, ChangedPath{Status: "A", Path: ".ai/changes/chg-0001/change.json"})
	requirePass(t, Evaluate(in))
	in = refInput(TierMedium, "x")
	in.Phase, in.Subject, in.Checks = PhaseDesign, nil, nil
	if hasCode(Evaluate(in), CodeChgRecordNotNew) {
		t.Fatal("design phase checked the diff")
	}
}
