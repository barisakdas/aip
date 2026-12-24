package e2e

import "testing"

// TestDesignPhaseApprovalsCarryIntoMerge: analysis and design are approved before any code exists;
// after the code is added the same approval files still count at merge; editing the design
// deliverable afterwards blocks the design gate and every dependent gate.
func TestDesignPhaseApprovalsCarryIntoMerge(t *testing.T) {
	r := newRepo(t, "chg-0001", companyPolicy(t), agent)
	later := map[string]map[string]any{}
	for _, s := range []string{"develop", "review", "qa", "security"} {
		later[s] = r.Stage(s)
		r.RemoveStage(s)
		delete(r.Head, r.ChangeDir()+"/"+s+".md")
	}
	r.Phase = "design"

	v := r.Check()
	wantBlocked(t, v, "GATE-APPROVALS-MISSING")
	if v.Res.Phase != "design" || v.Res.Risk.Tier != "medium" || len(v.Res.Risk.Paths) != 0 {
		t.Fatalf("design phase result: %s", v.Out)
	}
	for _, g := range []string{"g-develop", "g-review", "g-qa", "g-security", "g-final"} {
		if v.gate(g).Status != "not-evaluated" {
			t.Fatalf("%s evaluated in design phase:\n%s", g, v.Out)
		}
	}
	if code, rep := r.Subjects(); code != 0 || len(rep.Gates) != 2 {
		t.Fatalf("design-phase subjects: %d %+v", code, rep)
	}
	r.Approve("g-analysis", "approver-one")
	r.Approve("g-design", "approver-two")
	v = r.Check()
	wantPass(t, v)

	// Merge phase: code and the remaining stage deliverables are added; the design-phase approval files
	// are left exactly as they were committed.
	r.Phase = "merge"
	for _, s := range []string{"develop", "review", "qa", "security"} {
		r.Change["stages"] = append(r.Change["stages"].([]any), later[s])
		r.Head[r.ChangeDir()+"/"+s+".md"] = "# " + s + "\n\nAdded after design approval.\n"
	}
	r.Head["src/orders/export.go"] = "package orders\n\nfunc Export() string { return \"id\\n\" }\n"
	v = r.Check()
	wantBlocked(t, v, "GATE-APPROVALS-MISSING")
	if v.gate("g-analysis").Status != "passed" || v.gate("g-design").Status != "passed" || v.gate("g-design").Approvals != 1 {
		t.Fatalf("design-phase approvals no longer count at merge:\n%s", v.Out)
	}
	r.Approve("g-review", "approver-three")
	r.Approve("g-final", "approver-one")
	wantPass(t, r.Check())

	// The design deliverable is edited (and the record updated): the design gate and every dependent
	// gate is blocked, analysis is not.
	r.Head[r.ChangeDir()+"/design.md"] += "\nSwitch the export to JSON.\n"
	v = r.Check()
	wantBlocked(t, v, "GATE-APPROVALS-MISSING", "STG-DEPENDENCY-BLOCKED")
	wantNotice(t, v, "AUTH-STALE-SUBJECT", "g-design")
	if v.gate("g-analysis").Status != "passed" {
		t.Fatalf("analysis must stay approved:\n%s", v.Out)
	}
	for _, g := range []string{"g-design", "g-develop", "g-review", "g-qa", "g-security", "g-final"} {
		if v.gate(g).Status != "blocked" {
			t.Fatalf("%s not blocked after the design edit:\n%s", g, v.Out)
		}
	}
	// The design phase sees the same thing.
	r.Phase = "design"
	v = r.Check()
	wantBlocked(t, v, "GATE-APPROVALS-MISSING")
	wantNotice(t, v, "AUTH-STALE-SUBJECT", "g-design")
}
