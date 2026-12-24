package govern

import (
	"strings"
	"testing"
)

// F1: an approver whose platform id is among subject.actors counts on no gate of the change, whatever
// the producer ids in the change record claim.
func TestApproverInActorsNeverCounts(t *testing.T) {
	in := approvedInput(t, TierMedium)
	requirePass(t, Evaluate(in))
	in.Subject.Actors = append(in.Subject.Actors, "GitHub:Ayse")
	r := Evaluate(in)
	requireCodes(t, r, CodeGateApprovalsMissing)
	for _, g := range []string{"g-design", "g-final"} {
		if !hasNotice(r, CodeSodApproverIsAuthor, g) {
			t.Fatalf("no SOD-APPROVER-IS-AUTHOR on %s: %v", g, r.Notices)
		}
		if gateOf(r, g).Status != StatusBlocked {
			t.Fatalf("gate %s not blocked", g)
		}
	}
	// Design phase has no subject and no actors: early feedback only.
	in = refInput(TierMedium, "x")
	in.Phase, in.Subject, in.Checks = PhaseDesign, nil, nil
	approve(t, &in, map[string][]string{"g-design": {"ayse"}})
	requirePass(t, Evaluate(in))
}

func TestActorsValidated(t *testing.T) {
	for name, actors := range map[string][]string{
		"none":      nil,
		"duplicate": {"github:a", "github:a"},
		"pattern":   {"github a"},
		"too many":  make([]string, maxActors+1),
	} {
		in := refInput(TierMedium, "x")
		in.Subject.Actors = actors
		if name == "too many" {
			for i := range actors {
				actors[i] = "github:u" + strings.Repeat("x", i%100) + string(rune('a'+i%26))
			}
		}
		r := Evaluate(in)
		if !hasCode(r, CodeInSubjectInvalid) || len(r.Gates) != 0 {
			t.Fatalf("%s: %v", name, r.Codes)
		}
	}
}

// F2(c): only the change file, declared deliverables and approvals/<name>.json are change-record paths;
// another change's directory is CHG-FOREIGN-RECORD.
func TestChangeRecordAndForeignPaths(t *testing.T) {
	in := approvedInput(t, TierLow)
	dir := ChangeDirOf("chg-0001")
	in.Subject.ChangedPaths = append(in.Subject.ChangedPaths,
		ChangedPath{Status: "A", Path: dir + "/change.yaml"},
		ChangedPath{Status: "A", Path: dir + "/design.md"},
		ChangedPath{Status: "A", Path: dir + "/approvals/a.json"},
		ChangedPath{Status: "A", Path: dir + "/approvals/sub/a.json"},
		ChangedPath{Status: "A", Path: dir + "/approvals/run.sh"},
		ChangedPath{Status: "A", Path: dir + "/impl.js"})
	r := Evaluate(in)
	want := map[string]bool{dir + "/change.yaml": true, dir + "/design.md": true, dir + "/approvals/a.json": true}
	for _, p := range r.Risk.Paths {
		if p.Path == tierPaths[TierLow] {
			continue
		}
		if p.ChangeRecord != want[p.Path] || (p.ChangeRecord && p.Tier != "") || (!p.ChangeRecord && p.Tier != TierMedium) {
			t.Fatalf("path %s: %+v", p.Path, p)
		}
	}
	if r.Risk.Tier != TierMedium || hasCode(r, CodeChgForeignRecord) {
		t.Fatalf("risk %+v codes %v", r.Risk, r.Codes)
	}

	in = approvedInput(t, TierLow)
	in.Subject.ChangedPaths = append(in.Subject.ChangedPaths, ChangedPath{Status: "A", Path: ".ai/changes/chg-0002/approvals/g-final.json"},
		ChangedPath{Status: "M", Path: ".ai/changes/README.md"})
	r = Evaluate(in)
	if !hasFinding(r, Finding{Code: CodeChgForeignRecord, Path: ".ai/changes/chg-0002/approvals/g-final.json"}) ||
		hasFinding(r, Finding{Code: CodeChgForeignRecord, Path: ".ai/changes/README.md"}) {
		t.Fatalf("findings %v", r.Findings)
	}

	// A ChangeDir other than .ai/changes/<changeId> is invalid input.
	in = refInput(TierLow, "x")
	in.ChangeDir = "records/chg-0001"
	if r := Evaluate(in); !hasCode(r, CodeInChangeInvalid) {
		t.Fatalf("change dir accepted: %v", r.Codes)
	}
}

// F3: decision kinds admit only their statuses; any blocking question escalates its stage, and the
// stage gate binds the stage's decisions.
func TestDecisionStatusesAndBinding(t *testing.T) {
	for _, d := range []Decision{
		{ID: "d2", Kind: "blocking-question", Stage: "design", Text: "q", Status: "accepted"},
		{ID: "d2", Kind: "blocking-question", Stage: "design", Text: "q", Status: "rejected"},
		{ID: "d2", Kind: "decision", Stage: "design", Text: "q", Status: "open"},
		{ID: "d2", Kind: "assumption", Stage: "design", Text: "q", Status: "answered"},
	} {
		in := refInput(TierMedium, "x")
		in.Change.Decisions = append(in.Change.Decisions, d)
		if r := Evaluate(in); !hasCode(r, CodeInChangeInvalid) || len(r.Gates) != 0 {
			t.Fatalf("%s/%s accepted: %v", d.Kind, d.Status, r.Codes)
		}
	}
	in := approvedInput(t, TierMedium)
	in.Change.Decisions = append(in.Change.Decisions, Decision{ID: "d2", Kind: "blocking-question", Stage: "qa", Text: "q",
		Status: "answered", Resolution: "a"})
	before, _ := SubjectDigests(in)
	r := Evaluate(in)
	if gateOf(r, "g-qa").Mode != ModeHuman || !hasFinding(r, Finding{Code: CodeGateApprovalsMissing, GateID: "g-qa", Stage: "qa"}) {
		t.Fatalf("answered question did not escalate: %v", r.Findings)
	}
	in.Change.Decisions[1].Resolution = "b"
	after, _ := SubjectDigests(in)
	if before["g-qa"] == after["g-qa"] || before["g-design"] != after["g-design"] {
		t.Fatalf("decisions:qa binding: before %v after %v", before, after)
	}
}

func TestSecurityFloors(t *testing.T) {
	p := refPolicy()
	p.Approvers[1].PlatformIDs = nil
	if fs := ValidatePolicy(p, testPolicyPath); !hasFloor(fs, CodeFloorNoPlatformID, "approver:burak") {
		t.Fatalf("no platform id: %v", fs)
	}
	p = refPolicy()
	p.Approvers[0].PublicKeys = []string{"k-a"}
	p.Approvers[2].PublicKeys = []string{"k-b", "k-a"}
	if fs := ValidatePolicy(p, testPolicyPath); !hasFloor(fs, CodeFloorDuplicateKey, "approver:ceren") {
		t.Fatalf("duplicate key: %v", fs)
	}
	for _, days := range []int{-1, 366} {
		p = refPolicy()
		p.ApprovalMaxAgeDays = days
		if fs := ValidatePolicy(p, testPolicyPath); !hasFloor(fs, CodeFloorValue, "approvalMaxAgeDays") {
			t.Fatalf("approvalMaxAgeDays %d: %v", days, fs)
		}
	}
	if (&Policy{}).MaxApprovalAgeDays() != DefaultApprovalMaxAgeDays || (&Policy{ApprovalMaxAgeDays: 7}).MaxApprovalAgeDays() != 7 {
		t.Fatal("MaxApprovalAgeDays")
	}
}

func hasFloor(fs []Finding, code, ref string) bool {
	for _, f := range fs {
		if f.Code == code && f.Ref == ref {
			return true
		}
	}
	return false
}
