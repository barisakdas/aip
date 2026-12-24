//go:build !aip_verifier_only

package cli

// Refusal hints that need a real write path to be reached (excluded from the verifier-only build).

import (
	"strings"
	"testing"
	"time"

	"github.com/barisakdas/aip/internal/g1/g1test"
)

func TestChangeRefusalHints(t *testing.T) {
	tr, common := changeTree(t)
	n := 0
	run := func(args ...string) (int, string) {
		n++
		code, out, _ := runCLI(t, append(append(args, common...), "--at", time.Date(2026, 12, 9, 9, n, 0, 0, time.UTC).Format(time.RFC3339))...)
		return code, out
	}
	// dependency: implementation needs design, which is pending.
	code, out := run("change", "claim", "--stage", "implementation", "--actor", "agent:s1:claude-code")
	if code != 4 || !strings.Contains(out, "finding LIF-EVENT-INVALID ref=1 detail=dependency:design\n") ||
		!strings.Contains(out, "\nhint: stage implementation depends on stage design, which is pending; it can be claimed only after design is submitted\n") ||
		!strings.Contains(out, "\nhint: ref=1 is the position of the offending event in the record's event log") {
		t.Fatalf("dependency: %d\n%s", code, out)
	}
	// reason-required.
	if code, out := run("change", "claim", "--stage", "design", "--actor", "agent:s1:claude-code"); code != 0 {
		t.Fatal(out)
	}
	code, out = run("change", "release", "--stage", "design", "--actor", "agent:s1:claude-code")
	if code != 4 || !strings.Contains(out, "detail=reason-required\n") || !strings.Contains(out, "\nhint: handoff, release, return and reopen need --reason <text>") {
		t.Fatalf("reason: %d\n%s", code, out)
	}
	// not-holder names the holder.
	code, out = run("change", "submit", "--stage", "design", "--actor", "agent:s2:codex", "--deliverable", "design.md")
	if code != 4 || !strings.Contains(out, "detail=not-holder\n") ||
		!strings.Contains(out, "\nhint: stage design is held by agent:s1 (tool claude-code); only the holder may record submit") {
		t.Fatalf("not-holder: %d\n%s", code, out)
	}
	// --source: a missing file is told from a malformed value.
	tr.WriteFile("head/"+g1test.ChangeRel+"/design.md", []byte("# Design\n"))
	code, out = run("change", "submit", "--stage", "design", "--actor", "agent:s1:claude-code", "--deliverable", "design.md", "--source", "std@v7@file:"+tr.Path("nope.txt"))
	if code != 4 || !strings.Contains(out, "\nhint: --source names a file that cannot be read: ") || !strings.Contains(out, "write C:/...") {
		t.Fatalf("source file: %d\n%s", code, out)
	}
	code, out = run("change", "submit", "--stage", "design", "--actor", "agent:s1:claude-code", "--deliverable", "design.md", "--source", "std@v7@abc")
	if code != 4 || !strings.Contains(out, "\nhint: --source takes sourceId@version@<64 lowercase hex sha256>") {
		t.Fatalf("source value: %d\n%s", code, out)
	}
	// A real gate whose stage is not submitted: the reason, not SIGN-GATE-UNKNOWN.
	code, out = run("change", "approve", "--gate", "g-design", "--approver", "ayse", "--key", tr.Path(tr.KeyFile("ayse")), "--reason", "r")
	if code != 4 || strings.Contains(out, "SIGN-GATE-UNKNOWN") || !strings.Contains(out, "finding STG-MISSING gate=g-design stage=design\n") ||
		!strings.Contains(out, "\nhint: gate g-design cannot be signed yet: its subject binds stage(s) design with no submitted entry") {
		t.Fatalf("approve unsubmitted: %d\n%s", code, out)
	}
	if code, out = run("change", "approve", "--gate", "g-nowhere", "--approver", "ayse", "--key", tr.Path(tr.KeyFile("ayse")), "--reason", "r"); code != 4 ||
		!strings.Contains(out, "finding SIGN-GATE-UNKNOWN gate=g-nowhere path=--gate\n") {
		t.Fatalf("approve unknown gate: %d\n%s", code, out)
	}
	// convert of a change.json record.
	if code, out = run("change", "convert", "--format", "json"); code != 4 || !strings.Contains(out, "hint: change convert takes --format json") {
		t.Fatalf("convert json: %d\n%s", code, out)
	}
}
