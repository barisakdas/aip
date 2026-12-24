package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/g1"
	"github.com/barisakdas/aip/internal/g1/g1test"
)

// eventRequest writes event-<name>.json beneath the tree root and returns its path.
func eventRequest(tr *g1test.Tree, name string, m map[string]any) string {
	tr.T.Helper()
	doc := map[string]any{"schemaVersion": "g1-event-request-1", "request": "request.json"}
	for k, v := range m {
		doc[k] = v
	}
	b, err := json.Marshal(doc)
	if err != nil {
		tr.T.Fatal(err)
	}
	tr.WriteFile("event-"+name+".json", b)
	return tr.Path("event-" + name + ".json")
}

func agentActor(id string) map[string]any { return map[string]any{"kind": "agent", "id": id} }

// The lifecycle loop through the CLI: status shows the next legal event, gate event prints it, the agent
// appends it, status moves on. Nothing is written by the CLI.
func TestGateStatusAndEventFlow(t *testing.T) {
	tr := g1test.New(t)
	tr.Change["events"] = []any{}
	req := tr.Write()

	code, out, _ := runCLI(t, "gate", "status", req)
	want := "aip gate status: valid\nphase: merge\nchange: chg-0001\npolicy: " + gatePolicy + "\nresult: blocked\n" +
		"blocked-by GATE-APPROVALS-MISSING LIF-STAGE-NOT-SUBMITTED STG-DEPENDENCY-BLOCKED\n" +
		"stage design pending stale=false returns=0 gate=g-design status=blocked order=violated\n" +
		"next design claim by=any kinds=human,agent\n" +
		"stage implementation pending stale=false returns=0 gate=g-impl status=blocked order=not-applicable\n" +
		"stage review pending stale=false returns=0 gate=g-review status=blocked order=not-applicable\n" +
		"resume actionable design\nresume approvals g-design 0/1\nresume approvals g-review 0/1\nresume approvals g-final 0/1\n" + gTrailer
	if code != 0 || out != want {
		t.Fatalf("status %d:\n%s\nwant\n%s", code, out, want)
	}

	var events []any
	appendEvent := func(name string, m map[string]any) {
		t.Helper()
		code, out, _ := runCLI(t, "--json", "gate", "event", eventRequest(tr, name, m))
		var e struct {
			OK      bool   `json:"ok"`
			Command string `json:"command"`
			Data    struct {
				Legal bool           `json:"legal"`
				Event map[string]any `json:"event"`
				YAML  string         `json:"yaml"`
			} `json:"data"`
		}
		if code != 0 || json.Unmarshal([]byte(out), &e) != nil || !e.OK || e.Command != "gate event" || !e.Data.Legal ||
			!strings.HasPrefix(e.Data.YAML, "  - seq: ") {
			t.Fatalf("gate event %s: %d %s", name, code, out)
		}
		events = append(events, e.Data.Event)
		tr.Change["events"] = events
		tr.Write()
	}
	appendEvent("claim", map[string]any{"type": "claim", "stage": "design", "actor": agentActor("session-1"), "at": g1test.EventTime(0)})
	appendEvent("submit", map[string]any{"type": "submit", "stage": "design", "actor": agentActor("session-1"), "at": g1test.EventTime(1)})
	if events[1].(map[string]any)["deliverableSha256"] != g1test.Digest([]byte("# Design\n")) {
		t.Fatalf("submit digest %v", events[1])
	}

	// Text mode prints the event line and its YAML rendering.
	code, out, _ = runCLI(t, "gate", "event", eventRequest(tr, "claim-impl",
		map[string]any{"type": "claim", "stage": "implementation", "actor": map[string]any{"kind": "agent", "id": "session-2", "tool": "codex"}, "at": g1test.EventTime(2)}))
	lines := strings.Split(out, "\n")
	if code != 0 || lines[0] != "aip gate event: legal" || !strings.HasPrefix(lines[1], `{"seq":3,"type":"claim","stage":"implementation","actor":{"kind":"agent","id":"session-2","tool":"codex"},"at":"2026-12-09T09:02:00Z","prev":"`) ||
		lines[2] != "  - seq: 3" || lines[3] != `    type: "claim"` || lines[7] != `      id: "session-2"` || lines[8] != `      tool: "codex"` {
		t.Fatalf("text event:\n%s", out)
	}

	// A skipped claim (review before implementation is submitted) is refused with the position.
	code, out, _ = runCLI(t, "gate", "event", eventRequest(tr, "skip", map[string]any{"type": "claim", "stage": "review", "actor": agentActor("session-3"), "at": g1test.EventTime(2)}))
	if code != 4 || out != "aip gate event: refused\nfinding LIF-EVENT-INVALID ref=3 detail=dependency:implementation\nlegal: false\n" {
		t.Fatalf("skipped claim: %d %q", code, out)
	}
	// The refusal names the broken rule in JSON too, and a deliverable on a claim is forbidden.
	code, out, _ = runCLI(t, "--json", "gate", "event", eventRequest(tr, "skip", map[string]any{"type": "claim", "stage": "review", "actor": agentActor("session-3"), "at": g1test.EventTime(2)}))
	if code != 4 || !strings.Contains(out, `"findings":[{"code":"LIF-EVENT-INVALID","ref":"3","detail":"dependency:implementation"}]`) {
		t.Fatalf("skipped claim json: %d %s", code, out)
	}
	code, out, _ = runCLI(t, "gate", "event", eventRequest(tr, "claim-deliverable",
		map[string]any{"type": "claim", "stage": "implementation", "actor": agentActor("session-2"), "at": g1test.EventTime(2), "deliverable": "design.md"}))
	if code != 4 || out != "aip gate event: refused\nfinding LIF-EVENT-INVALID path=/deliverable ref=3 detail=field-forbidden:deliverable\nlegal: false\n" {
		t.Fatalf("deliverable on a claim: %d %q", code, out)
	}
	// An agent may not claim a human-only persona.
	tr.Policy["personas"].([]any)[1].(map[string]any)["fills"] = []any{"human"}
	tr.Write()
	code, out, _ = runCLI(t, "gate", "event", eventRequest(tr, "persona", map[string]any{"type": "claim", "stage": "implementation", "actor": agentActor("session-2"), "at": g1test.EventTime(2)}))
	if code != 4 || !strings.Contains(out, "finding PER-FILL-NOT-ALLOWED stage=implementation ref=agent\n") {
		t.Fatalf("persona: %d %q", code, out)
	}

	// A broken chain: status exits 4 with the finding and no stage rows.
	events[0].(map[string]any)["at"] = g1test.EventTime(5)
	tr.Change["events"] = events
	tr.Write()
	code, out, _ = runCLI(t, "gate", "status", req)
	if code != 4 || !strings.HasPrefix(out, "aip gate status: invalid\n") || strings.Contains(out, "\nstage ") || !strings.Contains(out, "finding LIF-EVENT-INVALID ref=2 detail=prev\n") ||
		!strings.Contains(out, "\nresult: blocked\nblocked-by ") {
		t.Fatalf("invalid log status: %d %q", code, out)
	}
}

// A submit for a stage without an entry and without a deliverable path names the missing field.
func TestGateEventSubmitWithoutDeliverable(t *testing.T) {
	tr := g1test.New(t)
	tr.Change["stages"] = []any{}
	tr.Change["events"] = []any{}
	tr.Write()
	code, out, _ := runCLI(t, "gate", "event", eventRequest(tr, "submit", map[string]any{"type": "submit", "stage": "design", "actor": agentActor("session-1"), "at": g1test.EventTime(0)}))
	if code != 4 || out != "aip gate event: refused\nfinding LIF-EVENT-INVALID path=/deliverable ref=1 detail=field-required:deliverable\nlegal: false\n" {
		t.Fatalf("submit without deliverable: %d %q", code, out)
	}
}

// In design phase status lists the approvals of the gates evaluated in that phase only (tree-stage gates
// and the final gate are not-evaluated) and says why the verdict is blocked.
func TestGateStatusDesignPhase(t *testing.T) {
	tr := g1test.New(t)
	tr.Design()
	req := tr.Write()
	code, out, _ := runCLI(t, "gate", "status", req)
	if code != 0 || !strings.Contains(out, "\nresult: blocked\nblocked-by GATE-APPROVALS-MISSING\nstage design ") ||
		!strings.Contains(out, "\nresume approvals g-design 0/1\ncoverage: ") || strings.Contains(out, "resume approvals g-review") ||
		strings.Contains(out, "resume approvals g-final") || !strings.Contains(out, "gate=g-review status=not-evaluated") {
		t.Fatalf("design-phase status: %d\n%s", code, out)
	}
}

// gate status of a complete tree and the brief's lifecycle rows.
func TestGateStatusComplete(t *testing.T) {
	tr := g1test.New(t)
	req := tr.Write()
	code, out, _ := runCLI(t, "--json", "gate", "status", req)
	var e struct {
		Data g1.StatusReport `json:"data"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &e) != nil || !e.Data.Valid || len(e.Data.Stages) != 3 || len(e.Data.Resume.Actionable) != 0 ||
		e.Data.BlockedBy == nil || (e.Data.Result == "pass") != (len(e.Data.BlockedBy) == 0) {
		t.Fatalf("status %d %s", code, out)
	}
	for _, s := range e.Data.Stages {
		if s.State != "submitted" || len(s.Next) != 1 || s.Next[0].Type != "reopen" {
			t.Fatalf("stage %+v", s)
		}
	}
	_, out, _ = runCLI(t, "gate", "subject", req)
	if !strings.Contains(out, "brief lifecycle design submitted returns=0 order=violated\n") {
		t.Fatalf("brief lifecycle row missing:\n%s", out)
	}
	// An event request that does not load is refused with the schema finding.
	code, out, _ = runCLI(t, "gate", "event", eventRequest(tr, "bad", map[string]any{"type": "approve"}))
	if code != 4 || !strings.HasPrefix(out, "aip gate event: refused\nfinding SCHEMA-INVALID") {
		t.Fatalf("bad request: %d %q", code, out)
	}
}

// The Core commands stay unavailable; only the candidate gate namespace gained commands.
func TestCoreLifecycleCommandsUnavailable(t *testing.T) {
	for _, c := range []string{"claim", "transition", "handoff", "status", "next"} {
		if code, _, _ := runCLI(t, c); code != 3 {
			t.Errorf("%s: exit %d", c, code)
		}
	}
}
