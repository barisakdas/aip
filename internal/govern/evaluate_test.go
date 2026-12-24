package govern

import (
	"testing"
)

func TestPositiveEveryTierAndTool(t *testing.T) {
	for _, tier := range tiers {
		var first string
		for _, tool := range []string{"claude-code", "codex"} {
			in := refInput(tier, tool)
			approve(t, &in, approvalPlan[tier])
			r := Evaluate(in)
			requirePass(t, r)
			if r.Risk.Tier != tier {
				t.Fatalf("tier %s, want %s", r.Risk.Tier, tier)
			}
			for _, g := range r.Gates {
				if g.Status != StatusPassed {
					t.Fatalf("gate %s status %s", g.GateID, g.Status)
				}
			}
			out := mustJSON(t, r)
			if first == "" {
				first = out
			} else if out != first {
				t.Fatalf("tool changed verdict:\n%s\n%s", first, out)
			}
		}
	}
}

func TestPositiveGateModesAndCounts(t *testing.T) {
	r := Evaluate(approvedInput(t, TierHigh))
	requirePass(t, r)
	want := map[string][3]any{
		"g-analysis": {ModeHuman, 1, 1}, "g-design": {ModeHuman, 2, 2}, "g-develop": {ModeAuto, 0, 0},
		"g-review": {ModeHuman, 2, 2}, "g-qa": {ModeHuman, 1, 1}, "g-security": {ModeHuman, 1, 1}, "g-final": {ModeHuman, 2, 2},
	}
	if len(r.Gates) != len(want) {
		t.Fatalf("gates %v", r.Gates)
	}
	for i, id := range []string{"g-analysis", "g-design", "g-develop", "g-review", "g-qa", "g-security", "g-final"} {
		g := r.Gates[i]
		w := want[id]
		if g.GateID != id || g.Mode != w[0] || g.Approvals != w[1] || g.Required != w[2] {
			t.Fatalf("gate %d = %+v, want %s %v", i, g, id, w)
		}
	}
}

func TestDeterminism(t *testing.T) {
	in := approvedInput(t, TierMedium)
	in.Subject.ChangedPaths = append(in.Subject.ChangedPaths, ChangedPath{Status: "A", Path: "docs/a.md"}, ChangedPath{Status: "M", Path: "docs/a.md"})
	in.Approvals = append(in.Approvals, Approval{ApproverID: "zed", GateID: "g-nope", Decision: DecisionApprove},
		Approval{ApproverID: "burak", GateID: "g-design", Decision: DecisionApprove, SubjectDigest: "x", PolicyDigest: testPolicyDigest})
	a, b := mustJSON(t, Evaluate(in)), mustJSON(t, Evaluate(in))
	if a != b {
		t.Fatalf("not deterministic:\n%s\n%s", a, b)
	}
	// Reversed approval order gives the same output.
	rev := in
	rev.Approvals = nil
	for i := len(in.Approvals) - 1; i >= 0; i-- {
		rev.Approvals = append(rev.Approvals, in.Approvals[i])
	}
	if c := mustJSON(t, Evaluate(rev)); c != a {
		t.Fatalf("order dependent:\n%s\n%s", a, c)
	}
}

func TestDesignPhase(t *testing.T) {
	in := refInput(TierMedium, "claude-code")
	in.Phase, in.Subject, in.Checks = PhaseDesign, nil, nil
	r := Evaluate(in)
	requireCodes(t, r, CodeGateApprovalsMissing)
	if !hasFinding(r, Finding{Code: CodeGateApprovalsMissing, GateID: "g-design", Stage: "design"}) {
		t.Fatalf("findings %v", r.Findings)
	}
	approve(t, &in, map[string][]string{"g-design": {"ayse"}})
	r = Evaluate(in)
	requirePass(t, r)
	if r.Risk.Tier != TierMedium || len(r.Risk.Paths) != 0 {
		t.Fatalf("risk %+v", r.Risk)
	}
	for _, g := range r.Gates {
		want := StatusNotEvaluated
		if g.GateID == "g-analysis" || g.GateID == "g-design" {
			want = StatusPassed
		}
		if g.Status != want {
			t.Fatalf("gate %s status %s, want %s", g.GateID, g.Status, want)
		}
	}
	digests, fs := SubjectDigests(in)
	if len(fs) != 0 || len(digests) != 2 || digests["g-final"] != "" {
		t.Fatalf("design digests %v %v", digests, fs)
	}
	// declaredRisk raises the design tier; an override is ignored without a diff.
	in.Change.DeclaredRisk = TierHigh
	in.Change.RiskOverride = &RiskOverride{Tier: TierLow, Reason: "x"}
	r = Evaluate(in)
	if r.Risk.Tier != TierHigh {
		t.Fatalf("design tier %s", r.Risk.Tier)
	}
	// An open assumption does not block design, but a new decision naming the design stage changes the
	// g-design subject (decisions:design): the earlier approval is stale until the gate is approved again.
	in.Change.DeclaredRisk, in.Change.RiskOverride = "", nil
	in.Change.Decisions = append(in.Change.Decisions, Decision{ID: "d2", Kind: "assumption", Stage: "design", Status: "open"})
	r = Evaluate(in)
	requireCodes(t, r, CodeGateApprovalsMissing)
	if !hasNotice(r, CodeAuthStaleSubject, "g-design") {
		t.Fatalf("decision not bound by g-design: %v", r.Notices)
	}
	in.Approvals = nil
	approve(t, &in, map[string][]string{"g-design": {"ayse"}})
	requirePass(t, Evaluate(in))
}

func TestDesignPhaseSkipsDeliverableStageAfterTree(t *testing.T) {
	in := refInput(TierMedium, "x")
	in.Phase, in.Subject, in.Checks = PhaseDesign, nil, nil
	in.Policy.Stages[4].Subject = SubjectDeliverable // qa depends on review (tree)
	approve(t, &in, map[string][]string{"g-design": {"ayse"}})
	r := Evaluate(in)
	requirePass(t, r)
	if gateOf(r, "g-qa").Status != StatusNotEvaluated {
		t.Fatalf("qa evaluated in design phase")
	}
}

// §10.4 and §3: a design approval survives a new commit, a tree-bound approval does not.
func TestCommitAfterApproval(t *testing.T) {
	in := approvedInput(t, TierMedium)
	newHead(&in, "d"+head40[1:])
	in.Subject.HeadTree = "e" + tree40[1:]
	in.Subject.ContentTree = "f" + content40[1:]
	in.Checks.HeadTree = in.Subject.HeadTree
	r := Evaluate(in)
	requireCodes(t, r, CodeGateApprovalsMissing)
	if gateOf(r, "g-design").Status != StatusPassed || gateOf(r, "g-design").Approvals != 1 {
		t.Fatalf("design approval did not survive: %+v", gateOf(r, "g-design"))
	}
	for _, g := range []string{"g-review", "g-security", "g-final"} {
		if !hasNotice(r, CodeAuthStaleSubject, g) || gateOf(r, g).Status != StatusBlocked {
			t.Fatalf("gate %s not stale: %s", g, mustJSON(t, r))
		}
	}
}

// §10.5: a deliverable edited after approval.
func TestDeliverableEditedAfterApproval(t *testing.T) {
	in := approvedInput(t, TierMedium)
	in.Deliverables["design"] = FileState{Exists: true, SHA256: hexSum("design v2")}
	r := Evaluate(in)
	requireCodes(t, r, CodeStgDigestMismatch, CodeStgDependencyBlocked)
	if !hasNotice(r, CodeAuthStaleSubject, "g-design") || !hasNotice(r, CodeAuthStaleSubject, "g-review") {
		t.Fatalf("notices %v", r.Notices)
	}
	// Recording the new digest in the change record keeps the approvals stale.
	in.Change.Stages[1].Deliverable.SHA256 = hexSum("design v2")
	r = Evaluate(in)
	requireCodes(t, r, CodeGateApprovalsMissing, CodeStgDependencyBlocked)
	if hasCode(r, CodeStgDigestMismatch) {
		t.Fatal("digest mismatch after update")
	}
	if g := gateOf(r, "g-develop"); g.Status != StatusBlocked {
		t.Fatalf("dependent gate %+v", g)
	}
}

// §10.1.
func TestStageMissing(t *testing.T) {
	in := approvedInput(t, TierMedium)
	in.Change.Stages = in.Change.Stages[1:] // drop analysis
	r := Evaluate(in)
	requireCodes(t, r, CodeStgMissing, CodeStgDependencyBlocked)
	if !hasFinding(r, Finding{Code: CodeStgMissing, Stage: "analysis"}) {
		t.Fatalf("findings %v", r.Findings)
	}
	_, fs := SubjectDigests(in)
	if len(fs) == 0 || fs[0].Code != CodeStgMissing {
		t.Fatalf("subject findings %v", fs)
	}

	in = approvedInput(t, TierMedium)
	in.Deliverables["qa"] = FileState{}
	requireCodes(t, Evaluate(in), CodeStgDeliverableMissing)
	delete(in.Deliverables, "qa")
	r = Evaluate(in)
	requireCodes(t, r, CodeStgDeliverableMissing, CodeStgDependencyBlocked)
	if !hasFinding(r, Finding{Code: CodeStgDependencyBlocked, Stage: "security", Ref: "qa"}) {
		t.Fatalf("findings %v", r.Findings)
	}
}

// §10.2 and §10.6, the counting side: replayed and forged approvals never count.
func TestReplayAndForgedApprovals(t *testing.T) {
	in := refInput(TierMedium, "x")
	digests, _ := SubjectDigests(in)
	other := refInput(TierMedium, "x")
	other.Change.ChangeID = "chg-0002"
	otherDigests, _ := SubjectDigests(other)
	if otherDigests["g-design"] == digests["g-design"] {
		t.Fatal("change id not bound")
	}
	approve(t, &in, approvalPlan[TierMedium])
	// Replace the design approval with one for another change and add one for another gate.
	for i := range in.Approvals {
		if in.Approvals[i].GateID == "g-design" {
			in.Approvals[i].SubjectDigest = otherDigests["g-design"]
		}
	}
	in.Approvals = append(in.Approvals, Approval{ApproverID: "burak", GateID: "g-design", Decision: DecisionApprove,
		SubjectDigest: digests["g-review"], PolicyDigest: testPolicyDigest, Ref: "replayed.json"})
	in.Approvals = append(in.Approvals, Approval{ApproverID: "burak", GateID: "g-other", Decision: DecisionApprove, Ref: "stray.json"})
	r := Evaluate(in)
	requireCodes(t, r, CodeGateApprovalsMissing)
	if gateOf(r, "g-design").Approvals != 0 || !hasNotice(r, CodeAuthStaleSubject, "g-design") || !hasNotice(r, CodeAuthWrongChange, "g-other") {
		t.Fatalf("%s", mustJSON(t, r))
	}
	// Approvals the verifier refused are reported and never counted.
	in = refInput(TierLow, "x")
	approve(t, &in, map[string][]string{"g-final": {"ayse"}})
	in.Rejected = []Finding{{Code: "AUTH-BAD-SIGNATURE", GateID: "g-review", Ref: "approvals/forged.json"}}
	r = Evaluate(in)
	requireCodes(t, r, CodeGateApprovalsMissing)
	if !hasNotice(r, "AUTH-BAD-SIGNATURE", "g-review") || hasCode(r, "AUTH-BAD-SIGNATURE") {
		t.Fatalf("%s", mustJSON(t, r))
	}
}

func TestApprovalNotices(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Approval)
		code   string
	}{
		{"stale policy", func(a *Approval) { a.PolicyDigest = hexSum("old") }, CodeAuthStalePolicy},
		{"unknown approver", func(a *Approval) { a.ApproverID = "mallory" }, CodeAuthUnknownApprover},
		{"role missing", func(a *Approval) { a.ApproverID = "deniz" }, CodeAuthRoleMissing},
		{"decision invalid", func(a *Approval) { a.Decision = "maybe" }, CodeAuthDecisionInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := approvedInput(t, TierMedium)
			for i := range in.Approvals {
				if in.Approvals[i].GateID == "g-design" {
					c.mutate(&in.Approvals[i])
					in.Approvals[i].Ref = ""
				}
			}
			r := Evaluate(in)
			requireCodes(t, r, CodeGateApprovalsMissing)
			if !hasNotice(r, c.code, "g-design") {
				t.Fatalf("notices %v", r.Notices)
			}
			for _, code := range r.Codes {
				if code == c.code {
					t.Fatalf("notice %s counted as blocking", code)
				}
			}
		})
	}
}

func TestExtraNonCountingApprovalDoesNotBlock(t *testing.T) {
	in := approvedInput(t, TierMedium)
	in.Approvals = append(in.Approvals, Approval{ApproverID: "burak", GateID: "g-design", Decision: DecisionApprove,
		SubjectDigest: "stale", PolicyDigest: testPolicyDigest})
	in.Approvals = append(in.Approvals, in.Approvals[0]) // duplicate counts once
	r := Evaluate(in)
	requirePass(t, r)
	if !hasNotice(r, CodeAuthStaleSubject, "g-design") {
		t.Fatalf("notices %v", r.Notices)
	}
}

func TestDistinctApproversRequired(t *testing.T) {
	in := refInput(TierHigh, "x")
	plan := approvalPlan[TierHigh]
	plan2 := map[string][]string{}
	for k, v := range plan {
		plan2[k] = v
	}
	plan2["g-design"] = []string{"ayse", "ayse"}
	approve(t, &in, plan2)
	r := Evaluate(in)
	requireCodes(t, r, CodeGateApprovalsMissing)
	if g := gateOf(r, "g-design"); g.Approvals != 1 || g.Required != 2 {
		t.Fatalf("%+v", g)
	}
}

func TestGateRejected(t *testing.T) {
	in := approvedInput(t, TierMedium)
	digests, _ := SubjectDigests(in)
	reject := Approval{ApproverID: "burak", GateID: "g-design", Decision: DecisionReject, SubjectDigest: digests["g-design"], PolicyDigest: testPolicyDigest}
	in.Approvals = append(in.Approvals, reject)
	requireCodes(t, Evaluate(in), CodeGateRejected, CodeStgDependencyBlocked)

	in = approvedInput(t, TierMedium)
	reject.GateID, reject.SubjectDigest, reject.ApproverID = "g-final", digests["g-final"], "burak"
	in.Approvals = append(in.Approvals, reject)
	requireCodes(t, Evaluate(in), CodeGateRejected)

	// A reject on an auto gate blocks it too; a stale reject does not.
	in = approvedInput(t, TierMedium)
	reject.GateID, reject.SubjectDigest, reject.ApproverID = "g-analysis", digests["g-analysis"], "ayse"
	in.Approvals = append(in.Approvals, reject)
	requireCodes(t, Evaluate(in), CodeGateRejected)
	in.Approvals[len(in.Approvals)-1].SubjectDigest = "stale"
	requirePass(t, Evaluate(in))
}

// §10.7.
func TestSeparationOfDuties(t *testing.T) {
	in := refInput(TierMedium, "x")
	in.Change.Stages[2].Producer = Actor{Kind: KindHuman, ID: "ceren"} // ceren develops and approves review
	approve(t, &in, approvalPlan[TierMedium])
	r := Evaluate(in)
	requireCodes(t, r, CodeGateApprovalsMissing)
	if !hasNotice(r, CodeSodApproverIsProducer, "g-review") {
		t.Fatalf("notices %v", r.Notices)
	}
	// The final gate binds every stage: a producer of any stage cannot approve it.
	in = refInput(TierMedium, "x")
	in.Change.Stages[0].Producer = Actor{Kind: KindHuman, ID: "ayse"}
	approve(t, &in, approvalPlan[TierMedium])
	r = Evaluate(in)
	if !hasNotice(r, CodeSodApproverIsProducer, "g-final") || !hasNotice(r, CodeSodApproverIsProducer, "g-design") {
		t.Fatalf("notices %v", r.Notices)
	}
	// The reviewer is the developer.
	in = approvedInput(t, TierMedium)
	in.Change.Stages[3].Producer.ID = "agent-develop"
	r = Evaluate(in)
	requireCodes(t, r, CodeSodReviewerIsAuthor)
	if !hasFinding(r, Finding{Code: CodeSodReviewerIsAuthor, Stage: "review", Ref: "develop"}) {
		t.Fatalf("findings %v", r.Findings)
	}
}

// §10.8.
func TestDeclaredRiskOnlyRaises(t *testing.T) {
	in := approvedInput(t, TierHigh)
	in.Change.DeclaredRisk = TierLow
	r := Evaluate(in)
	requirePass(t, r)
	if r.Risk.Tier != TierHigh {
		t.Fatalf("tier %s", r.Risk.Tier)
	}
	in = refInput(TierLow, "x")
	in.Change.DeclaredRisk = TierMedium
	approve(t, &in, approvalPlan[TierMedium])
	r = Evaluate(in)
	requirePass(t, r)
	if r.Risk.Tier != TierMedium {
		t.Fatalf("tier %s", r.Risk.Tier)
	}
}

func TestRiskPaths(t *testing.T) {
	in := refInput(TierLow, "x")
	in.Subject.ChangedPaths = []ChangedPath{
		{Status: "M", Path: "docs/guide.md"},
		{Status: "A", Path: "db/migrations/0001.sql"},
		{Status: "D", Path: "docs/migrations/x/y.md"},
		{Status: "M", Path: "AGENTS.md"},
		{Status: "M", Path: "main.go"},
	}
	r := Evaluate(in)
	want := []PathRisk{
		{Path: "AGENTS.md", Tier: TierHigh, Rules: []string{}, Protected: true},
		{Path: "db/migrations/0001.sql", Tier: TierHigh, Rules: []string{"auth-code"}},
		{Path: "docs/guide.md", Tier: TierLow, Rules: []string{"docs"}},
		{Path: "docs/migrations/x/y.md", Tier: TierHigh, Rules: []string{"auth-code"}},
		{Path: "main.go", Tier: TierMedium, Rules: []string{}},
	}
	if mustJSON(t, r.Risk.Paths) != mustJSON(t, want) || r.Risk.Tier != TierHigh || !r.Risk.PolicyChange {
		t.Fatalf("risk %s", mustJSON(t, r.Risk))
	}
	in.Subject.ChangedPaths = nil
	if r := Evaluate(in); r.Risk.Tier != TierMedium || r.Risk.PolicyChange {
		t.Fatalf("empty diff risk %+v", r.Risk)
	}
}

// §10.9.
func TestRiskOverride(t *testing.T) {
	lowerable := func() Input {
		in := refInput(TierMedium, "x") // src/orders/export.go matches no rule: default medium
		in.Change.RiskOverride = &RiskOverride{Tier: TierLow, Reason: "generated docs only"}
		return in
	}
	t.Run("applied", func(t *testing.T) {
		in := lowerable()
		approve(t, &in, map[string][]string{RiskOverrideGate: {"deniz"}})
		approve(t, &in, approvalPlan[TierLow])
		r := Evaluate(in)
		requirePass(t, r)
		if r.Risk.Tier != TierLow || r.Risk.Computed != TierMedium || r.Risk.Override != OverrideApplied {
			t.Fatalf("risk %+v", r.Risk)
		}
		if g := r.Gates[0]; g.GateID != RiskOverrideGate || g.Status != StatusPassed || g.Approvals != 1 {
			t.Fatalf("override gate %+v", g)
		}
	})
	t.Run("unauthorized without approval", func(t *testing.T) {
		in := lowerable()
		approve(t, &in, approvalPlan[TierMedium])
		r := Evaluate(in)
		requireCodes(t, r, CodeRiskOverrideUnauthorized)
		if r.Risk.Tier != TierMedium || r.Risk.Override != OverrideUnauthorized {
			t.Fatalf("risk %+v", r.Risk)
		}
	})
	t.Run("unauthorized role", func(t *testing.T) {
		in := lowerable()
		approve(t, &in, map[string][]string{RiskOverrideGate: {"ayse"}})
		r := Evaluate(in)
		requireCodes(t, r, CodeRiskOverrideUnauthorized)
		if !hasNotice(r, CodeAuthRoleMissing, RiskOverrideGate) {
			t.Fatalf("notices %v", r.Notices)
		}
	})
	t.Run("rejected", func(t *testing.T) {
		in := lowerable()
		approve(t, &in, map[string][]string{RiskOverrideGate: {"deniz"}})
		in.Policy.Approvers[1].Roles = append(in.Policy.Approvers[1].Roles, "risk-authority")
		d, _ := SubjectDigests(in)
		in.Approvals = append(in.Approvals, Approval{ApproverID: "burak", GateID: RiskOverrideGate, Decision: DecisionReject,
			SubjectDigest: d[RiskOverrideGate], PolicyDigest: testPolicyDigest})
		requireCodes(t, Evaluate(in), CodeRiskOverrideUnauthorized)
	})
	t.Run("against explicit rule", func(t *testing.T) {
		in := refInput(TierHigh, "x")
		in.Change.RiskOverride = &RiskOverride{Tier: TierMedium, Reason: "trust me"}
		approve(t, &in, map[string][]string{RiskOverrideGate: {"deniz"}})
		r := Evaluate(in)
		requireCodes(t, r, CodeRiskOverrideRefused)
		if r.Risk.Tier != TierHigh {
			t.Fatalf("tier %s", r.Risk.Tier)
		}
	})
	t.Run("policy change", func(t *testing.T) {
		in := lowerable()
		in.Subject.ChangedPaths = append(in.Subject.ChangedPaths, ChangedPath{Status: "M", Path: "CLAUDE.md"})
		in.Change.RiskOverride.Tier = TierMedium
		requireCodes(t, Evaluate(in), CodeRiskOverrideRefused)
	})
	t.Run("below declared", func(t *testing.T) {
		in := lowerable()
		in.Change.DeclaredRisk = TierMedium
		requireCodes(t, Evaluate(in), CodeRiskOverrideRefused)
	})
	t.Run("not lowering", func(t *testing.T) {
		in := lowerable()
		in.Change.RiskOverride.Tier = TierHigh
		approve(t, &in, approvalPlan[TierHigh])
		r := Evaluate(in)
		requirePass(t, r)
		if r.Risk.Tier != TierHigh || r.Risk.Override != OverrideNotLowering {
			t.Fatalf("risk %+v", r.Risk)
		}
	})
	t.Run("stray override approval", func(t *testing.T) {
		in := approvedInput(t, TierMedium)
		in.Approvals = append(in.Approvals, Approval{ApproverID: "deniz", GateID: RiskOverrideGate, Decision: DecisionApprove})
		r := Evaluate(in)
		requirePass(t, r)
		if !hasNotice(r, CodeAuthWrongChange, RiskOverrideGate) {
			t.Fatalf("notices %v", r.Notices)
		}
	})
}

// §10.10: no waiver.
func TestRequiredChecks(t *testing.T) {
	for _, outcome := range []string{"failed", "skipped", "not_run", "unknown", ""} {
		in := approvedInput(t, TierMedium)
		code := CodeChkNotPassed
		if outcome == "" {
			in.Checks.Results = in.Checks.Results[1:]
			code = CodeChkMissing
		} else {
			in.Checks.Results[0].Outcome = outcome
		}
		r := Evaluate(in)
		requireCodes(t, r, code)
		if !hasFinding(r, Finding{Code: code, Stage: "develop", Ref: "unit-tests"}) {
			t.Fatalf("%s: findings %v", outcome, r.Findings)
		}
	}
	// sast is required only at high.
	in := approvedInput(t, TierMedium)
	in.Checks.Results = in.Checks.Results[:2]
	requirePass(t, Evaluate(in))
	in = approvedInput(t, TierHigh)
	in.Checks.Results = in.Checks.Results[:2]
	requireCodes(t, Evaluate(in), CodeChkMissing)
}

// §10.11 and §10.19.
func TestStaleChecksAndDirtySubject(t *testing.T) {
	in := approvedInput(t, TierMedium)
	in.Checks.HeadTree = "f" + tree40[1:]
	requireCodes(t, Evaluate(in), CodeChkStale)
	in = approvedInput(t, TierMedium)
	in.Subject.Dirty = true
	requireCodes(t, Evaluate(in), CodeSubjDirty)
}

// §10.12.
func TestPolicyChange(t *testing.T) {
	for _, p := range []string{testPolicyPath, ".github/workflows/ci.yml", "AGENTS.md", ".ai/standards/other.md"} {
		in := refInput(TierLow, "x")
		in.Subject.ChangedPaths = []ChangedPath{{Status: "M", Path: p}, {Status: "A", Path: testChangeFile}}
		plan := map[string][]string{}
		for k, v := range approvalPlan[TierHigh] {
			plan[k] = v
		}
		plan["g-final"] = []string{"burak", "ceren"}
		approve(t, &in, plan)
		r := Evaluate(in)
		requireCodes(t, r, CodeGatePolicyOwnerMissing)
		if r.Risk.Tier != TierHigh || !r.Risk.PolicyChange {
			t.Fatalf("%s: risk %+v", p, r.Risk)
		}
		in.Approvals = nil
		approve(t, &in, approvalPlan[TierHigh]) // ayse is a policy owner
		requirePass(t, Evaluate(in))
	}
}

// §10.13.
func TestChangeCitesOldPolicy(t *testing.T) {
	for _, mutate := range []func(*Change){
		func(c *Change) { c.Policy.SHA256 = hexSum("old policy") },
		func(c *Change) { c.Policy.Revision = 2 },
		func(c *Change) { c.Policy.PolicyID = "other" },
	} {
		in := approvedInput(t, TierMedium)
		mutate(in.Change)
		requireCodes(t, Evaluate(in), CodeChgPolicyStale)
	}
}

// §10.14 and decision handling.
func TestDecisions(t *testing.T) {
	in := approvedInput(t, TierMedium)
	in.Change.Decisions = append(in.Change.Decisions, Decision{ID: "d2", Kind: "blocking-question", Stage: "design", Text: "Format?", Status: "open"})
	r := Evaluate(in)
	requireCodes(t, r, CodeDecBlockingOpen, CodeStgDependencyBlocked)
	if !hasFinding(r, Finding{Code: CodeDecBlockingOpen, Stage: "design", Ref: "d2"}) {
		t.Fatalf("findings %v", r.Findings)
	}

	for _, c := range []struct {
		d    Decision
		code string
	}{
		{Decision{ID: "d3", Kind: "assumption", Stage: "design", Status: "rejected"}, CodeDecAssumptionRejected},
		{Decision{ID: "d3", Kind: "assumption", Status: "open"}, CodeDecAssumptionOpen},
		{Decision{ID: "d3", Kind: "decision", Stage: "nowhere", Status: "accepted"}, CodeDecStageUnknown},
		{Decision{ID: "d3", Kind: "blocking-question", Stage: "nowhere", Status: "open"}, CodeDecBlockingOpen},
	} {
		in := approvedInput(t, TierMedium)
		in.Change.Decisions = append(in.Change.Decisions, c.d)
		approveFinal(t, &in)
		requireCodes(t, Evaluate(in), c.code)
	}
}

// approveFinal re-approves the final gate after a change to the decision log.
func approveFinal(t *testing.T, in *Input) {
	kept := in.Approvals[:0]
	for _, a := range in.Approvals {
		if a.GateID != "g-final" {
			kept = append(kept, a)
		}
	}
	in.Approvals = kept
	approve(t, in, map[string][]string{"g-final": {"ayse"}})
}

func TestEscalation(t *testing.T) {
	// An answered blocking question makes the analysis gate human at low tier.
	in := refInput(TierLow, "x")
	in.Change.Decisions = append(in.Change.Decisions, Decision{ID: "d2", Kind: "blocking-question", Stage: "analysis", Text: "q", Status: "answered",
		ResolvedBy: &Actor{Kind: KindHuman, ID: "mehmet"}, Resolution: "a"})
	approve(t, &in, approvalPlan[TierLow])
	r := Evaluate(in)
	requireCodes(t, r, CodeGateApprovalsMissing)
	if g := gateOf(r, "g-analysis"); g.Mode != ModeHuman || g.Required != 1 {
		t.Fatalf("%+v", g)
	}
	approve(t, &in, map[string][]string{"g-analysis": {"ayse"}})
	requirePass(t, Evaluate(in))

	// escalate: true on an auto gate with minApprovals 0 still needs one approval.
	in = approvedInput(t, TierLow)
	in.Change.Stages[2].Escalate = true
	in.Policy.Stages[2].Gate.ApproverRoles = []string{"code-authority"}
	requireCodes(t, Evaluate(in), CodeGateApprovalsMissing)
}

// §10.15 and §10.16.
func TestPersonaContract(t *testing.T) {
	in := approvedInput(t, TierMedium)
	in.Policy.Personas[1].Fills = []string{KindHuman}
	r := Evaluate(in)
	requireCodes(t, r, CodePerFillNotAllowed)

	in = approvedInput(t, TierMedium)
	in.Change.Stages[2].Sources = []SourceCitation{{SourceID: "jira"}}
	r = Evaluate(in)
	requireCodes(t, r, CodeSrcNotAllowed)
	if !hasFinding(r, Finding{Code: CodeSrcNotAllowed, Stage: "develop", Ref: "jira"}) {
		t.Fatalf("findings %v", r.Findings)
	}

	in = approvedInput(t, TierMedium)
	in.Change.Stages[1].Sources = nil
	r = Evaluate(in)
	requireCodes(t, r, CodeSrcMandatoryMissing)
	if !hasFinding(r, Finding{Code: CodeSrcMandatoryMissing, Stage: "design", Ref: "confluence-arch"}) {
		t.Fatalf("findings %v", r.Findings)
	}
}

// §10.20.
func TestAdapters(t *testing.T) {
	in := approvedInput(t, TierMedium)
	in.Adapters["AGENTS.md"] = FileState{Exists: true, SHA256: hexSum("old")}
	r := Evaluate(in)
	requireCodes(t, r, CodeAdpStale)
	if !hasFinding(r, Finding{Code: CodeAdpStale, Path: "AGENTS.md"}) {
		t.Fatalf("findings %v", r.Findings)
	}
	in.Adapters["AGENTS.md"] = FileState{Exists: true}
	requireCodes(t, Evaluate(in), CodeAdpStale)
	delete(in.Adapters, "AGENTS.md")
	requireCodes(t, Evaluate(in), CodeAdpNotSupplied)
}

func TestUnknownChangeStage(t *testing.T) {
	in := approvedInput(t, TierMedium)
	in.Change.Stages = append(in.Change.Stages, ChangeStage{Stage: "extra", Producer: Actor{Kind: KindAgent, ID: "a"},
		Deliverable: Deliverable{Path: "x.md", SHA256: hexSum("x")}})
	requireCodes(t, Evaluate(in), CodeStgUnknown)
}

func TestInputFindingsStop(t *testing.T) {
	good := approvedInput(t, TierMedium)
	cases := []struct {
		name   string
		mutate func(*Input)
		code   string
	}{
		{"nil policy", func(in *Input) { in.Policy = nil }, CodeInPolicyMissing},
		{"nil change", func(in *Input) { in.Change = nil }, CodeInChangeMissing},
		{"phase", func(in *Input) { in.Phase = "deploy" }, CodeInPhaseInvalid},
		{"digest", func(in *Input) { in.PolicyDigest = "ABC" }, CodeInPolicyDigest},
		{"no subject", func(in *Input) { in.Subject = nil }, CodeInSubjectMissing},
		{"no checks", func(in *Input) { in.Checks = nil }, CodeInChecksMissing},
		{"design subject", func(in *Input) { in.Phase = PhaseDesign; in.Checks = nil }, CodeInSubjectForbidden},
		{"design checks", func(in *Input) { in.Phase = PhaseDesign; in.Subject = nil }, CodeInChecksForbidden},
		{"change id", func(in *Input) { in.Change.ChangeID = "Bad" }, CodeInChangeInvalid},
		{"declared", func(in *Input) { in.Change.DeclaredRisk = "extreme" }, CodeInChangeInvalid},
		{"override tier", func(in *Input) { in.Change.RiskOverride = &RiskOverride{Tier: "none"} }, CodeInChangeInvalid},
		{"duplicate stage", func(in *Input) { in.Change.Stages = append(in.Change.Stages, in.Change.Stages[0]) }, CodeInChangeInvalid},
		{"producer kind", func(in *Input) { in.Change.Stages[0].Producer.Kind = "robot" }, CodeInChangeInvalid},
		{"deliverable path", func(in *Input) { in.Change.Stages[0].Deliverable.Path = "../x" }, CodeInChangeInvalid},
		{"source id", func(in *Input) { in.Change.Stages[1].Sources[0].SourceID = "" }, CodeInChangeInvalid},
		{"decision", func(in *Input) { in.Change.Decisions[0].Status = "maybe" }, CodeInChangeInvalid},
		{"duplicate decision", func(in *Input) { in.Change.Decisions = append(in.Change.Decisions, in.Change.Decisions[0]) }, CodeInChangeInvalid},
		{"commit", func(in *Input) { in.Subject.HeadCommit = "xyz" }, CodeInSubjectInvalid},
		{"changed path", func(in *Input) { in.Subject.ChangedPaths[0].Path = "/etc/passwd" }, CodeInSubjectInvalid},
		{"path status", func(in *Input) { in.Subject.ChangedPaths[0].Status = "X" }, CodeInSubjectInvalid},
		{"checks tree", func(in *Input) { in.Checks.HeadTree = "" }, CodeInChecksInvalid},
		{"outcome", func(in *Input) { in.Checks.Results[0].Outcome = "waived" }, CodeInChecksInvalid},
		{"duplicate check", func(in *Input) { in.Checks.Results = append(in.Checks.Results, in.Checks.Results[0]) }, CodeInChecksInvalid},
		{"floor", func(in *Input) { in.Policy.Risk.Default = TierLow }, CodeFloorRiskDefault},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := good
			in.Policy, in.Change = refPolicy(), cloneChange(good.Change)
			s, k := *good.Subject, *good.Checks
			s.ChangedPaths = append([]ChangedPath(nil), s.ChangedPaths...)
			k.Results = append([]CheckResult(nil), k.Results...)
			in.Subject, in.Checks = &s, &k
			c.mutate(&in)
			r := Evaluate(in)
			requireCodes(t, r, c.code)
			if len(r.Gates) != 0 {
				t.Fatalf("semantic evaluation ran: %s", mustJSON(t, r))
			}
			if d, fs := SubjectDigests(in); len(d) != 0 || len(fs) == 0 {
				t.Fatalf("SubjectDigests ran: %v %v", d, fs)
			}
		})
	}
	r := Evaluate(Input{})
	requireCodes(t, r, CodeInPolicyMissing, CodeInChangeMissing, CodeInPhaseInvalid, CodeInPolicyDigest)
}

func cloneChange(c *Change) *Change {
	x := *c
	x.Stages = nil
	for _, s := range c.Stages {
		s.Sources = append([]SourceCitation(nil), s.Sources...)
		x.Stages = append(x.Stages, s)
	}
	x.Decisions = append([]Decision(nil), c.Decisions...)
	return &x
}
