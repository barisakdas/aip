package govern

import "testing"

// Committing an approval file changes headCommit and headTree but not contentTree: every approval stays
// valid. A change to contentTree makes tree-bound approvals stale.
func TestApprovalCommitKeepsSubject(t *testing.T) {
	in := approvedInput(t, TierMedium)
	newHead(&in, "1"+head40[1:])
	in.Subject.HeadTree = "2" + tree40[1:]
	in.Checks.HeadTree = in.Subject.HeadTree
	requirePass(t, Evaluate(in))

	in.Subject.ContentTree = "3" + content40[1:]
	r := Evaluate(in)
	requireCodes(t, r, CodeGateApprovalsMissing)
	if !hasNotice(r, CodeAuthStaleSubject, "g-final") || gateOf(r, "g-design").Status != StatusPassed {
		t.Fatalf("content change: %s", mustJSON(t, r))
	}
}

func TestContentTreeValidated(t *testing.T) {
	in := approvedInput(t, TierMedium)
	in.Subject.ContentTree = "xyz"
	requireCodes(t, Evaluate(in), CodeInSubjectInvalid)
	in = approvedInput(t, TierMedium)
	in.ChangeDir = "../x"
	requireCodes(t, Evaluate(in), CodeInChangeInvalid)
}

// §4: paths inside this change's own directory set no tier; other changes' directories do.
func TestChangeRecordPathsExcluded(t *testing.T) {
	in := refInput(TierLow, "x")
	in.ChangeDir = ".ai/changes/" + in.Change.ChangeID
	in.Subject.ChangedPaths = append(in.Subject.ChangedPaths,
		ChangedPath{Status: "A", Path: in.ChangeDir + "/design.md"},
		ChangedPath{Status: "A", Path: in.ChangeDir + "/approvals/a.json"})
	r := Evaluate(in)
	if r.Risk.Tier != TierLow {
		t.Fatalf("tier %s: %s", r.Risk.Tier, mustJSON(t, r))
	}
	records := 0
	for _, p := range r.Risk.Paths {
		if p.ChangeRecord {
			records++
			if p.Tier != "" || len(p.Rules) != 0 {
				t.Fatalf("change-record path carries a tier: %+v", p)
			}
		}
	}
	if records != 3 {
		t.Fatalf("change-record paths %d: %s", records, mustJSON(t, r))
	}

	// Another change's directory is an ordinary path (default tier).
	in.Subject.ChangedPaths = append(in.Subject.ChangedPaths, ChangedPath{Status: "M", Path: ".ai/changes/chg-9999/design.md"})
	if r := Evaluate(in); r.Risk.Tier != TierMedium {
		t.Fatalf("other change excluded: %s", r.Risk.Tier)
	}

	// Only change-record paths: the default tier.
	in.Subject.ChangedPaths = []ChangedPath{{Status: "A", Path: in.ChangeDir + "/design.md"}}
	if r := Evaluate(in); r.Risk.Tier != TierMedium {
		t.Fatalf("only change-record paths: %s", r.Risk.Tier)
	}

	// A protected path inside the change directory is never excluded.
	in.Policy.ProtectedPaths = append(in.Policy.ProtectedPaths, in.ChangeDir+"/approvals/")
	in.Subject.ChangedPaths = []ChangedPath{{Status: "A", Path: in.ChangeDir + "/approvals/a.json"}}
	if r := Evaluate(in); r.Risk.Tier != TierHigh || !r.Risk.PolicyChange {
		t.Fatalf("protected change-record path excluded: %s", mustJSON(t, r))
	}
}
