package e2e

// The G1 lifecycle (§2.7) end to end: every event is proposed with `aip gate event`, appended by the
// actor, and the change is read back with `aip gate status` and `aip gate check`, all through cli.Run.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/g1"
	"github.com/barisakdas/aip/internal/g1/g1test"
)

// lifeRepo is a medium-risk change with an empty event log under the company policy, extended by
// lifecycle (a YAML block appended at the top level) when given.
func lifeRepo(t *testing.T, lifecycle string) *Repo {
	t.Helper()
	policy := companyPolicy(t)
	if lifecycle != "" {
		policy += "\nlifecycle:\n" + lifecycle
	}
	r := newRepo(t, "chg-0001", policy, agentVariant("claude-code"))
	r.Head["src/orders/export.go"] = "package orders\n\n// Export writes orders as CSV.\nfunc Export() string { return \"id\\n\" }\n"
	r.Change["events"] = []any{}
	return r
}

// lifeClock hands out increasing event times.
type lifeClock struct{ n int }

func (c *lifeClock) next() string { c.n++; return g1test.EventTime(c.n) }

// Event proposes one event with `aip --json gate event`; a legal event is appended to the change.
func (r *Repo) Event(typ, stage string, actor Producer, at string, extra map[string]any) (bool, []string) {
	r.t.Helper()
	r.Write()
	doc := map[string]any{"schemaVersion": "g1-event-request-1", "request": "request.json", "type": typ, "stage": stage,
		"actor": producerMap(actor), "at": at}
	for k, v := range extra {
		doc[k] = v
	}
	r.signSeq++
	rel := fmt.Sprintf("event-%d.json", r.signSeq)
	r.writeJSON(rel, doc)
	code, out, _ := runCLI("--json", "gate", "event", r.path(rel))
	e := parseEnvelope(r.t, out)
	var d struct {
		Legal    bool           `json:"legal"`
		Event    map[string]any `json:"event"`
		Findings []struct {
			Code, Stage, Ref string
		} `json:"findings"`
	}
	if err := json.Unmarshal(e.Data, &d); err != nil || e.Command != "gate event" || d.Legal != (code == 0) || (code != 0 && code != 4) {
		r.t.Fatalf("gate event: %d %s", code, out)
	}
	var codes []string
	for _, f := range d.Findings {
		codes = append(codes, f.Code+"@"+f.Stage+f.Ref)
	}
	if d.Legal {
		r.Change["events"] = append(r.Change["events"].([]any), d.Event)
	}
	return d.Legal, codes
}

// must proposes events that have to be legal.
func (r *Repo) must(typ, stage string, actor Producer, at string, extra map[string]any) {
	r.t.Helper()
	if ok, codes := r.Event(typ, stage, actor, at, extra); !ok {
		r.t.Fatalf("%s %s by %s refused: %v", typ, stage, actor.ID, codes)
	}
}

// Status runs `aip --json gate status`.
func (r *Repo) Status() (int, g1.StatusReport) {
	r.t.Helper()
	code, out, _ := runCLI("--json", "gate", "status", r.Write())
	var rep g1.StatusReport
	if err := json.Unmarshal(parseEnvelope(r.t, out).Data, &rep); err != nil {
		r.t.Fatalf("status: %v\n%s", err, out)
	}
	return code, rep
}

func stageOf(rep g1.StatusReport, id string) (state string, returns int, holder string) {
	for _, s := range rep.Stages {
		if s.Stage == id {
			if s.Holder != nil {
				holder = s.Holder.ID
			}
			return s.State, s.Returns, holder
		}
	}
	return "", 0, ""
}

// The narrative: an empty log blocks; analysis and design are claimed, submitted and approved; develop
// is claimed by one session and handed to another; review returns develop for a missing test; develop is
// reworked; the design approval given before the return still counts, the stages after the return are
// approved again; the change passes.
func TestLifecycleNarrative(t *testing.T) {
	r := lifeRepo(t, "")
	v := agentVariant("claude-code")
	clk := &lifeClock{}

	v1 := r.Check()
	for _, s := range stageOrder {
		wantFinding(t, v1, "LIF-STAGE-NOT-SUBMITTED", s)
	}
	code, rep := r.Status()
	if code != 0 || !rep.Valid || strings.Join(rep.Resume.Actionable, ",") != "analysis" {
		t.Fatalf("empty log status %d %+v", code, rep)
	}

	for _, s := range []string{"analysis", "design"} {
		r.must("claim", s, v.Of(s), clk.next(), nil)
		r.must("submit", s, v.Of(s), clk.next(), nil)
	}
	r.Approve("g-analysis", "approver-one")
	r.Approve("g-design", "approver-two")

	// develop: claimed by one session, handed over with a reason, submitted by the producer.
	first := Producer{"agent", "claude-code-session-develop-a", "claude-code"}
	r.must("claim", "develop", first, clk.next(), nil)
	if ok, codes := r.Event("handoff", "develop", first, clk.next(), map[string]any{"to": producerMap(v.Of("develop"))}); ok || strings.Join(codes, ",") != "LIF-EVENT-INVALID@6" {
		t.Fatalf("handoff without reason: %v %v", ok, codes)
	}
	r.must("handoff", "develop", first, clk.next(), map[string]any{"to": producerMap(v.Of("develop")), "reason": "Session ended; continuing in a new one"})
	if ok, _ := r.Event("submit", "develop", first, clk.next(), nil); ok {
		t.Fatal("the former holder submitted")
	}
	r.must("submit", "develop", v.Of("develop"), clk.next(), nil)

	// review returns develop.
	r.must("claim", "review", v.Of("review"), clk.next(), nil)
	r.must("return", "review", v.Of("review"), clk.next(), map[string]any{"target": "develop", "reason": "No test covers an empty order list"})
	_, rep = r.Status()
	if st, n, _ := stageOf(rep, "develop"); st != "returned" || n != 1 {
		t.Fatalf("develop after return: %s %d", st, n)
	}
	if st, _, _ := stageOf(rep, "review"); st != "returned" {
		t.Fatalf("review after return: %s", st)
	}
	wantFinding(t, r.Check(), "LIF-STAGE-NOT-SUBMITTED", "develop")

	// Rework: the test is added, develop and the stages after it are done again.
	r.Head["src/orders/export_test.go"] = "package orders\n\nimport \"testing\"\n\nfunc TestExportEmpty(t *testing.T) { _ = Export() }\n"
	r.Head[r.ChangeDir()+"/develop.md"] += "\nAdded a test for an empty order list.\n"
	for _, s := range []string{"develop", "review", "qa", "security"} {
		r.must("claim", s, v.Of(s), clk.next(), nil)
		r.must("submit", s, v.Of(s), clk.next(), nil)
	}
	_, rep = r.Status()
	if len(rep.Resume.Actionable) != 0 || strings.Contains(fmt.Sprint(rep.Resume.MissingApprovals), "g-design") {
		t.Fatalf("resume after rework: %+v", rep.Resume)
	}
	r.Approve("g-review", "approver-three")
	r.Approve("g-final", "approver-one")
	v2 := r.Check()
	wantPass(t, v2)
	if v2.gate("g-develop").Returns != 1 {
		t.Fatalf("g-develop returns %+v", v2.gate("g-develop"))
	}
	if _, out, _ := runCLI("gate", "subject", r.Write()); !strings.Contains(out, "brief lifecycle develop submitted returns=1 order=not-applicable\n") {
		t.Fatalf("brief:\n%s", out)
	}
}

// An approval given before a return does not count after the rework, even with identical bytes.
func TestLifecycleApprovalBeforeReturnIsStale(t *testing.T) {
	r := lifeRepo(t, "")
	v := agentVariant("claude-code")
	clk := &lifeClock{}
	for _, s := range stageOrder {
		r.must("claim", s, v.Of(s), clk.next(), nil)
		r.must("submit", s, v.Of(s), clk.next(), nil)
	}
	r.ApprovePlan(plan("medium"))
	wantPass(t, r.Check())
	r.must("reopen", "design", v.Of("design"), clk.next(), map[string]any{"reason": "The export format needs a second look"})
	r.must("claim", "design", v.Of("design"), clk.next(), nil)
	r.must("submit", "design", v.Of("design"), clk.next(), nil) // the same bytes as before
	v2 := r.Check()
	wantNotice(t, v2, "AUTH-STALE-SUBJECT", "g-design")
	wantFinding(t, v2, "GATE-APPROVALS-MISSING", "g-design")
}

// Negative variants, each through the CLI.
func TestLifecycleNegative(t *testing.T) {
	v := agentVariant("claude-code")
	full := func(r *Repo, clk *lifeClock) {
		for _, s := range stageOrder {
			r.must("claim", s, v.Of(s), clk.next(), nil)
			r.must("submit", s, v.Of(s), clk.next(), nil)
		}
	}

	t.Run("edited earlier event", func(t *testing.T) {
		r := lifeRepo(t, "")
		full(r, &lifeClock{})
		r.Change["events"].([]any)[2].(map[string]any)["at"] = g1test.EventTime(100)
		wantFinding(t, r.Check(), "LIF-EVENT-INVALID", "")
		if code, rep := r.Status(); code != 4 || rep.Valid || len(rep.Stages) != 0 {
			t.Fatalf("status of a broken log: %d %+v", code, rep)
		}
	})

	t.Run("stage claimed but not submitted", func(t *testing.T) {
		r := lifeRepo(t, "")
		clk := &lifeClock{}
		full(r, clk)
		r.Change["events"] = r.Change["events"].([]any)[:11]
		r.ApprovePlan(plan("medium"))
		v := r.Check()
		wantFinding(t, v, "LIF-STAGE-NOT-SUBMITTED", "security")
		if _, rep := r.Status(); rep.Stages[5].State != "claimed" || len(rep.Resume.Actionable) != 1 {
			t.Fatalf("status %+v", rep.Stages[5])
		}
	})

	t.Run("skipped claim and two holders", func(t *testing.T) {
		r := lifeRepo(t, "")
		clk := &lifeClock{}
		if ok, codes := r.Event("claim", "design", v.Of("design"), clk.next(), nil); ok || strings.Join(codes, ",") != "LIF-EVENT-INVALID@1" {
			t.Fatalf("skipped claim: %v %v", ok, codes)
		}
		r.must("claim", "analysis", v.Of("analysis"), clk.next(), nil)
		if ok, codes := r.Event("claim", "analysis", Producer{"agent", "other-session", "codex"}, clk.next(), nil); ok || strings.Join(codes, ",") != "LIF-EVENT-INVALID@2" {
			t.Fatalf("second holder: %v %v", ok, codes)
		}
	})

	t.Run("persona fill on a claim", func(t *testing.T) {
		policy := personaFills(t, companyPolicy(t), "security", "[human]")
		r := newRepo(t, "chg-0001", policy, agentVariant("claude-code"))
		r.Change["events"] = []any{}
		if ok, codes := r.Event("claim", "analysis", v.Of("analysis"), g1test.EventTime(1), nil); !ok {
			t.Fatalf("analysis claim refused: %v", codes)
		}
		r.Change["events"] = []any{}
		r.SetProducer("security", Producer{"human", "ilker", ""})
		clk := &lifeClock{}
		for _, s := range stageOrder[:5] {
			r.must("claim", s, v.Of(s), clk.next(), nil)
			r.must("submit", s, v.Of(s), clk.next(), nil)
		}
		if ok, codes := r.Event("claim", "security", v.Of("security"), clk.next(), nil); ok || strings.Join(codes, ",") != "PER-FILL-NOT-ALLOWED@securityagent" {
			t.Fatalf("agent claim of a human persona: %v %v", ok, codes)
		}
	})

	t.Run("maxReturns exceeded makes the gate human", func(t *testing.T) {
		r := lifeRepo(t, "  maxReturns: 1\n")
		clk := &lifeClock{}
		full(r, clk)
		for i := 0; i < 2; i++ {
			r.must("reopen", "review", v.Of("review"), clk.next(), map[string]any{"reason": "Second look"})
			r.must("claim", "review", v.Of("review"), clk.next(), nil)
			r.must("return", "review", v.Of("review"), clk.next(), map[string]any{"target": "develop", "reason": "Still missing a test"})
			for _, s := range []string{"develop", "review", "qa", "security"} {
				r.must("claim", s, v.Of(s), clk.next(), nil)
				r.must("submit", s, v.Of(s), clk.next(), nil)
			}
		}
		r.ApprovePlan(plan("medium"))
		v := r.Check()
		g := v.gate("g-develop")
		if g.Mode != "human" || g.Returns != 2 || g.Required != 1 {
			t.Fatalf("g-develop %+v", g)
		}
		wantFinding(t, v, "GATE-APPROVALS-MISSING", "g-develop")
		r.Approve("g-develop", "approver-two")
		wantPass(t, r.Check())
	})

	t.Run("stale claim takeover", func(t *testing.T) {
		r := lifeRepo(t, "  claimTtlHours: 1\n")
		r.must("claim", "analysis", v.Of("analysis"), "2026-12-09T10:00:00Z", nil)
		other := Producer{"agent", "claude-code-session-rescue", "claude-code"}
		if ok, _ := r.Event("claim", "analysis", other, "2026-12-09T11:00:00Z", nil); ok {
			t.Fatal("takeover at the TTL boundary")
		}
		if _, rep := r.Status(); !rep.Stages[0].Stale {
			t.Fatalf("claim not stale at 12:30: %+v", rep.Stages[0])
		}
		r.must("claim", "analysis", other, "2026-12-09T11:00:01Z", nil)
	})

	t.Run("strict order", func(t *testing.T) {
		r := lifeRepo(t, "  sequencing: strict\n")
		full(r, &lifeClock{})
		r.ApprovePlan(plan("medium"))
		dir := r.ChangeDir() + "/"
		docs := []string{dir + "change.yaml", dir + "analysis.md", dir + "design.md"}
		approvals := []string{dir + "approvals/g-analysis-approver-one.json", dir + "approvals/g-design-approver-two.json"}
		rest := []string{"src/orders/export.go", dir + "develop.md", dir + "review.md", dir + "qa.md", dir + "security.md",
			dir + "approvals/g-review-approver-three.json", dir + "approvals/g-final-approver-one.json"}
		r.CommitPaths = [][]string{docs, approvals, rest}
		wantPass(t, r.Check())
		r.CommitPaths = [][]string{append(append(append([]string{}, docs...), "src/orders/export.go"), approvals...), rest}
		v := r.Check()
		wantFinding(t, v, "LIF-ORDER-CODE-BEFORE-DESIGN", "analysis")
		wantFinding(t, v, "LIF-ORDER-CODE-BEFORE-DESIGN", "design")
		r.CommitPaths = [][]string{docs, approvals, rest}
		r.MutSubject = func(s map[string]any) { s["headCommit"] = strings.Repeat("a", 40) }
		wantStopped(t, r.Check(), "IN-SUBJECT-INVALID")
	})
}
