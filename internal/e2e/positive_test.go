package e2e

import (
	"reflect"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/govern"
)

type gateWant struct {
	id, mode     string
	approvals    int
	required     int
	statusPassed bool
}

// TestPositiveAgentIndependence runs a low, a medium and a high risk change through every stage,
// once per producer variant (Claude Code, Codex, Copilot, a human team). The verdict and the whole
// gate structure must be byte-identical: who wrote the change does not alter the rules.
func TestPositiveAgentIndependence(t *testing.T) {
	cases := []struct {
		tier  string
		paths map[string][]string // changed path -> rules (non change-record paths)
		gates []gateWant
	}{
		{"low", map[string][]string{"docs/guide.md": {"docs"}}, []gateWant{
			{"g-analysis", "auto", 0, 0, true}, {"g-design", "auto", 0, 0, true}, {"g-develop", "auto", 0, 0, true},
			{"g-review", "human", 1, 1, true}, {"g-qa", "auto", 0, 0, true}, {"g-security", "auto", 0, 0, true},
			{"g-final", "human", 1, 1, true}}},
		{"medium", map[string][]string{"src/orders/export.go": {}, "src/orders/service.go": {}}, []gateWant{
			{"g-analysis", "human", 1, 1, true}, {"g-design", "human", 1, 1, true}, {"g-develop", "auto", 0, 0, true},
			{"g-review", "human", 1, 1, true}, {"g-qa", "auto", 0, 0, true}, {"g-security", "auto", 0, 0, true},
			{"g-final", "human", 1, 1, true}}},
		{"high", map[string][]string{"src/auth/login.go": {"auth"}}, []gateWant{
			{"g-analysis", "human", 2, 2, true}, {"g-design", "human", 2, 2, true}, {"g-develop", "human", 2, 2, true},
			{"g-review", "human", 2, 2, true}, {"g-qa", "human", 2, 2, true}, {"g-security", "human", 2, 2, true},
			{"g-final", "human", 2, 2, true}}},
	}
	for _, c := range cases {
		t.Run(c.tier, func(t *testing.T) {
			var first Verdict
			for i, v := range variants {
				r := scenario(t, c.tier, v)
				// Before any approval the change is blocked on approvals only.
				if c.tier != "low" || v.Name == "claude-code" {
					before := r.Check()
					wantBlocked(t, before, "GATE-APPROVALS-MISSING")
					for _, code := range before.Res.Codes {
						if code != "GATE-APPROVALS-MISSING" && code != "STG-DEPENDENCY-BLOCKED" {
							t.Fatalf("%s: unexpected code %s before approval:\n%s", v.Name, code, before.Out)
						}
					}
				}
				r.ApprovePlan(plan(c.tier))
				got := r.Check()
				wantPass(t, got)
				if len(got.Res.Notices) != 0 {
					t.Fatalf("%s: notices on a clean pass:\n%s", v.Name, got.Out)
				}
				if string(got.Res.Risk.Tier) != c.tier || got.Res.Risk.PolicyChange {
					t.Fatalf("%s: risk %+v", v.Name, got.Res.Risk)
				}
				for p, rules := range c.paths {
					pr, ok := got.pathRisk(p)
					if !ok || string(pr.Tier) != c.tier || !reflect.DeepEqual(pr.Rules, rules) {
						t.Fatalf("%s: path %s: %+v", v.Name, p, pr)
					}
				}
				for _, pr := range got.Res.Risk.Paths {
					if strings.HasPrefix(pr.Path, r.ChangeDir()+"/") != pr.ChangeRecord {
						t.Fatalf("%s: change-record marking of %s", v.Name, pr.Path)
					}
				}
				if len(got.Res.Gates) != len(c.gates) {
					t.Fatalf("%s: gates %+v", v.Name, got.Res.Gates)
				}
				for j, w := range c.gates {
					g := got.Res.Gates[j]
					if g.GateID != w.id || g.Mode != w.mode || g.Approvals != w.approvals || g.Required != w.required ||
						(g.Status == govern.StatusPassed) != w.statusPassed {
						t.Fatalf("%s: gate %d = %+v, want %+v", v.Name, j, g, w)
					}
				}
				if i == 0 {
					first = got
					continue
				}
				if got.Out != first.Out || got.Exit != first.Exit {
					t.Fatalf("agent independence broken: %s differs from %s:\n%s\n%s", v.Name, variants[0].Name, got.Out, first.Out)
				}
			}
		})
	}
}

// TestPositiveSubjectThenSign is the human flow: `gate subject` lists exactly the statements that
// `approval sign` signs; the signed document carries the listed digests.
func TestPositiveSubjectThenSign(t *testing.T) {
	r := scenario(t, "medium", agentVariant("claude-code"))
	code, rep := r.Subjects()
	if code != 0 || rep.Result != "complete" || len(rep.Gates) != 7 || rep.ChangeID != "chg-0001" || rep.PolicyDigest != digest(r.Policy) {
		t.Fatalf("subject: %d %+v", code, rep)
	}
	st := r.SubjectOf("g-design")
	doc := r.ApproveWith("g-design", "approver-two", SignOpt{}, "design.json")
	if !strings.Contains(doc, `"subjectDigest":"`+st.SubjectDigest+`"`) || !strings.Contains(doc, `"policyDigest":"`+st.PolicyDigest+`"`) {
		t.Fatalf("signed document does not carry the listed subject: %s", doc)
	}
}

// TestDeterminism: the same inputs give byte-identical stdout, in both output modes.
func TestDeterminism(t *testing.T) {
	r := approved(t, "high", humanVariant, nil)
	r.Head["src/auth/login.go"] += "// late edit\n" // a blocked verdict with notices exercises more output
	a, b := r.Check(), r.Check()
	if a.Out != b.Out {
		t.Fatalf("json output differs:\n%s\n%s", a.Out, b.Out)
	}
	c1, t1 := r.CheckText()
	c2, t2 := r.CheckText()
	if c1 != 4 || c1 != c2 || t1 != t2 {
		t.Fatalf("text output differs: %d %d\n%s\n%s", c1, c2, t1, t2)
	}
}
