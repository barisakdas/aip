package govern

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func sum(b string) string {
	s := sha256.Sum256([]byte(b))
	return hex.EncodeToString(s[:])
}

// The framing is checked against literal byte strings, independent of the implementation.
func TestSubjectFraming(t *testing.T) {
	items := map[string]string{"tree": "T", "base": "B", "deliverable:design": "D2", "deliverable:analysis": "D1", "head": "H"}
	want := sum("AIP-G1-SUBJECT\nchg-0001\ng-develop\nbase\tB\ndeliverable:analysis\tD1\ndeliverable:design\tD2\nhead\tH\ntree\tT\n")
	if got := subjectDigest("chg-0001", "g-develop", items); got != want {
		t.Fatalf("subject digest %s, want %s", got, want)
	}
	// Frozen value: changing the framing must be a deliberate, visible edit.
	if got := subjectDigest("c", "g", map[string]string{"k": "v"}); got != sum("AIP-G1-SUBJECT\nc\ng\nk\tv\n") {
		t.Fatalf("frozen subject %s", got)
	}
	if got := subjectDigest("c", "g", nil); got != sum("AIP-G1-SUBJECT\nc\ng\n") {
		t.Fatalf("empty subject %s", got)
	}
}

func TestDecisionsFraming(t *testing.T) {
	ds := []Decision{
		{ID: "d2", Kind: "assumption", Stage: "", Status: "open", Text: "t2"},
		{ID: "d1", Kind: "blocking-question", Stage: "design", Status: "answered", Text: "Which format?", Resolution: "CSV"},
	}
	want := sum("AIP-G1-DECISIONS\n" +
		"d1\tblocking-question\tdesign\tanswered\t" + sum("Which format?") + "\t" + sum("CSV") + "\n" +
		"d2\tassumption\t\topen\t" + sum("t2") + "\t" + sum("") + "\n")
	if got := decisionsDigest(ds); got != want {
		t.Fatalf("decisions digest %s, want %s", got, want)
	}
	if got := decisionsDigest(nil); got != sum("AIP-G1-DECISIONS\n") {
		t.Fatalf("empty decisions %s", got)
	}
	if ds[0].ID != "d2" {
		t.Fatal("decisionsDigest reordered its input")
	}
}

func TestSubjectDigestsBindings(t *testing.T) {
	in := refInput(TierMedium, "x")
	d, fs := SubjectDigests(in)
	if len(fs) != 0 {
		t.Fatalf("findings %v", fs)
	}
	del := func(s string) string { return hexSum(s + " v1") }
	// g-design binds the decisions naming the design stage (d1), framed like decisionsDigest (F3).
	designDecisions := sum("AIP-G1-DECISIONS\nd1\tdecision\tdesign\taccepted\t" + sum("Use CSV") + "\t" + sum("") + "\n")
	// events:<stage> frames the stage's own events (no returns here): each canonical line's SHA-256.
	events := func(stage string) string {
		s := "AIP-G1-EVENTS\n" + stage + "\n"
		for _, ev := range in.Change.Events {
			if ev.Stage == stage {
				s += sum(EventLine(ev)) + "\n"
			}
		}
		return sum(s)
	}
	if want := sum("AIP-G1-SUBJECT\nchg-0001\ng-design\ndecisions:design\t" + designDecisions + "\ndeliverable:analysis\t" + del("analysis") +
		"\ndeliverable:design\t" + del("design") + "\nevents:design\t" + events("design") + "\n"); d["g-design"] != want {
		t.Fatalf("g-design %s, want %s", d["g-design"], want)
	}
	if want := sum("AIP-G1-SUBJECT\nchg-0001\ng-review\nbase\t" + base40 + "\ndeliverable:analysis\t" + del("analysis") +
		"\ndeliverable:design\t" + del("design") + "\ndeliverable:develop\t" + del("develop") + "\ndeliverable:review\t" + del("review") +
		"\nevents:review\t" + events("review") + "\ntree\t" + content40 + "\n"); d["g-review"] != want {
		t.Fatalf("g-review %s, want %s", d["g-review"], want)
	}
	final := "AIP-G1-SUBJECT\nchg-0001\ng-final\nbase\t" + base40 + "\ndecisions\t" + decisionsDigest(in.Change.Decisions)
	for _, s := range []string{"analysis", "design", "develop", "qa", "review", "security"} {
		final += "\ndeliverable:" + s + "\t" + del(s)
	}
	final += "\npolicy\t" + testPolicyDigest + "\nrisk\tmedium\ntree\t" + content40 + "\n"
	if d["g-final"] != sum(final) {
		t.Fatalf("g-final %s, want %s", d["g-final"], sum(final))
	}
	if len(d) != 7 {
		t.Fatalf("digests %v", d)
	}
	in.Change.RiskOverride = &RiskOverride{Tier: TierLow, Reason: "generated docs only"}
	d, _ = SubjectDigests(in)
	want := sum("AIP-G1-SUBJECT\nchg-0001\nrisk-override\nbase\t" + base40 +
		"\nreason-sha256\t" + sum("generated docs only") + "\ntier\tlow\ntree\t" + content40 + "\n")
	if d[RiskOverrideGate] != want {
		t.Fatalf("risk-override %s, want %s", d[RiskOverrideGate], want)
	}
	// Stability: same input, same digests.
	again, _ := SubjectDigests(in)
	if mustJSON(t, again) != mustJSON(t, d) {
		t.Fatal("digests not stable")
	}
}

func TestSubjectDigestSensitivity(t *testing.T) {
	baseIn := refInput(TierMedium, "x")
	before, _ := SubjectDigests(baseIn)
	cases := []struct {
		name    string
		mutate  func(*Input)
		changed []string
		same    []string
	}{
		{"new content", func(in *Input) { in.Subject.ContentTree = "1" + content40[1:] },
			[]string{"g-develop", "g-review", "g-final"}, []string{"g-analysis", "g-design"}},
		{"approval commit only", func(in *Input) { newHead(in, "1"+head40[1:]); in.Subject.HeadTree = "2" + tree40[1:] },
			nil, []string{"g-analysis", "g-design", "g-develop", "g-review", "g-security", "g-final"}},
		{"new base", func(in *Input) { in.Subject.BaseCommit = "1" + base40[1:] },
			[]string{"g-develop", "g-final"}, []string{"g-design"}},
		{"analysis edited", func(in *Input) { in.Deliverables["analysis"] = FileState{Exists: true, SHA256: hexSum("v2")} },
			[]string{"g-analysis", "g-design", "g-security", "g-final"}, nil},
		{"security edited", func(in *Input) { in.Deliverables["security"] = FileState{Exists: true, SHA256: hexSum("v2")} },
			[]string{"g-security", "g-final"}, []string{"g-qa", "g-design"}},
		{"decision changed", func(in *Input) { in.Change.Decisions[0].Text = "Use JSON" },
			[]string{"g-final"}, []string{"g-security"}},
		{"risk changed", func(in *Input) { in.Change.DeclaredRisk = TierHigh },
			[]string{"g-final"}, []string{"g-review"}},
	}
	for _, c := range cases {
		in := refInput(TierMedium, "x")
		c.mutate(&in)
		after, _ := SubjectDigests(in)
		for _, g := range c.changed {
			if after[g] == before[g] {
				t.Errorf("%s: %s unchanged", c.name, g)
			}
		}
		for _, g := range c.same {
			if after[g] != before[g] {
				t.Errorf("%s: %s changed", c.name, g)
			}
		}
	}
}
