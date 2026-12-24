//go:build !aip_verifier_only

package cli

// Guidance tests that write records (excluded from the verifier-only build).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/g1/g1test"
)

func TestChangeResumeAndTakeover(t *testing.T) {
	_, common := changeTree(t)
	at := func(ts string, args ...string) (int, string) {
		code, out, _ := runCLI(t, append(append(args, common...), "--at", ts)...)
		return code, out
	}
	if code, out := at("2026-12-09T09:00:00Z", "change", "decision", "add", "--kind", "blocking-question", "--stage", "design", "--text", "Which export format: CSV or JSON?"); code != 0 {
		t.Fatal(out)
	}
	if code, out := at("2026-12-09T09:01:00Z", "change", "claim", "--stage", "design", "--actor", "agent:session-1:claude-code"); code != 0 {
		t.Fatal(out)
	}
	code, out := at("2026-12-09T09:02:00Z", "change", "status")
	if code != 0 || !strings.Contains(out, "\nresume question d1 text=\"Which export format: CSV or JSON?\"\n") ||
		!strings.Contains(out, "\nstage design claimed holder=agent:session-1 tool=claude-code stale=false takeover-after=2026-12-12T09:01:00Z returns=0") {
		t.Fatalf("status: %s", out)
	}
	// Another session cannot take the claim over before the TTL boundary; the refusal says who holds it and when.
	code, out = at("2026-12-09T10:00:00Z", "change", "claim", "--stage", "design", "--actor", "agent:session-9:claude-code")
	if code != 4 || !strings.Contains(out, "detail=claim-not-stale\nhint: stage design is held by agent:session-1; another actor may take it over only after 2026-12-12T09:01:00Z") {
		t.Fatalf("takeover: %d %s", code, out)
	}
	// A long question is cut in the status row.
	long := strings.Repeat("é", 300)
	at("2026-12-09T10:01:00Z", "change", "decision", "add", "--kind", "blocking-question", "--stage", "design", "--text", long)
	_, out = at("2026-12-09T10:02:00Z", "change", "status")
	if !strings.Contains(out, "resume question d2 text="+strings.Repeat("é", maxTextRow)+"...\n") {
		t.Fatalf("long question: %s", out)
	}
}

func TestChangeHintsWarningsNotes(t *testing.T) {
	tr, common := changeTree(t)
	ts := []string{"--at", "2026-12-09T09:00:00Z"}
	// The record was not written by the commands: the first write says the rewrite drops its form.
	code, out, _ := runCLI(t, append(append([]string{"change", "decision", "add", "--kind", "assumption", "--stage", "design", "--text", "CSV only"}, common...), ts...)...)
	if code != 0 || !strings.HasSuffix(out, "\nnote: change.json was rewritten in canonical form; comments were not kept\n") {
		t.Fatalf("first write: %s", out)
	}
	code, out, _ = runCLI(t, append(append([]string{"change", "decision", "add", "--kind", "assumption", "--stage", "design", "--text", "UTF-8"}, common...), ts...)...)
	if code != 0 || strings.Contains(out, "note:") {
		t.Fatalf("second write: %s", out)
	}
	// --by: an agent may record a resolution (the binding answer is the human gate approval, §2.2); a tool
	// suffix is refused with a hint.
	code, out, _ = runCLI(t, append(append([]string{"change", "decision", "resolve", "--id", "d1", "--resolution", "ok", "--status", "accepted", "--by", "agent:s1:claude-code"}, common...), ts...)...)
	if code != 4 || !strings.Contains(out, "finding CHG-ARG-INVALID path=--by\nhint: --by takes kind:id with kind human or agent and no tool") {
		t.Fatalf("--by with a tool: %d %s", code, out)
	}
	if code, out, _ = runCLI(t, append(append([]string{"change", "decision", "resolve", "--id", "d1", "--resolution", "ok", "--status", "accepted", "--by", "agent:s1"}, common...), ts...)...); code != 0 {
		t.Fatalf("--by agent: %d %s", code, out)
	}
	// --source file: the digest of a saved copy of what was read.
	src := tr.Path("jira-SHOP-1.txt")
	os.WriteFile(src, []byte("SHOP-1 rev 4\n"), 0o644)
	runCLI(t, append(append([]string{"change", "claim", "--stage", "design", "--actor", "agent:s1"}, common...), ts...)...)
	code, out, _ = runCLI(t, append(append([]string{"change", "submit", "--stage", "design", "--actor", "agent:s1", "--deliverable", "design.md",
		"--source", "arch-std@SHOP-1 rev 4@file:" + src}, common...), ts...)...)
	if code != 0 || !strings.Contains(string(changeFile(t, tr)), `"sha256": "`+g1test.Digest([]byte("SHOP-1 rev 4\n"))+`"`) {
		t.Fatalf("--source file: %d %s", code, out)
	}
	code, out, _ = runCLI(t, append(append([]string{"change", "submit", "--stage", "design", "--actor", "agent:s1", "--source", "arch-std@v@file:" + tr.Path("missing.txt")}, common...), ts...)...)
	if code != 4 || !strings.Contains(out, "finding CHG-ARG-INVALID path=--source\nhint: --source names a file that cannot be read: ") {
		t.Fatalf("--source missing file: %d %s", code, out)
	}
	// A missing change file names where it was looked for.
	code, out, _ = runCLI(t, "change", "claim", "--repo", tr.Path("head/src"), "--change", g1test.ChangeID, "--stage", "design", "--actor", "agent:s1",
		"--policy", tr.Path("head/"+g1test.PolicyRel), "--at", "2026-12-09T09:00:00Z")
	if code != 4 || !strings.Contains(out, "finding IN-FILE-MISSING ref=change\nhint: no change file (change.yaml, change.yml or change.json) in ") {
		t.Fatalf("missing change: %d %s", code, out)
	}
	code, out, _ = runCLI(t, "change", "status", "--repo", tr.Path("head/nowhere"), "--change", g1test.ChangeID)
	if code != 4 || !strings.Contains(out, "finding IN-FILE-MISSING ref=policy\n") || !strings.Contains(out, "hint: no policy file at "+textSafe(filepath.Join(tr.Path("head/nowhere"), ".ai", "standards", "aip-governance.yaml"))) {
		t.Fatalf("missing policy: %d %s", code, out)
	}
}

func TestChangeReturnEffectAndApproveWarning(t *testing.T) {
	tr := g1test.New(t)
	tr.Subject["actors"] = []any{"github:ayse"} // the approver pushed to the pull request
	tr.Write()
	merge := []string{"--repo", tr.Path("head"), "--change", g1test.ChangeID, "--policy", tr.Path("trusted/policy.json"),
		"--policy-path", g1test.PolicyRel, "--subject", tr.Path("subject.json"), "--checks", tr.Path("checks.json"), "--at", "2026-12-09T12:30:00Z"}
	code, out, _ := runCLI(t, append([]string{"change", "approve", "--gate", "g-final", "--approver", "ayse", "--key", tr.Path(tr.KeyFile("ayse")),
		"--reason", "Final", "--dry-run"}, merge...)...)
	if code != 0 || !strings.Contains(out, "\nwarning: approver ayse is among the subject's actors (github:ayse): this approval will not count (SOD-APPROVER-IS-AUTHOR)\n") {
		t.Fatalf("approve warning: %d %s", code, out)
	}
	// The return names its target.
	common := []string{"--repo", tr.Path("head"), "--change", g1test.ChangeID, "--policy", tr.Path("head/" + g1test.PolicyRel), "--policy-path", g1test.PolicyRel}
	runCLI(t, append([]string{"change", "reopen", "--stage", "review", "--actor", "agent:session-3:copilot", "--reason", "x", "--at", "2026-12-09T12:31:00Z"}, common...)...)
	runCLI(t, append([]string{"change", "claim", "--stage", "review", "--actor", "agent:session-3:copilot", "--at", "2026-12-09T12:32:00Z"}, common...)...)
	code, out, _ = runCLI(t, append([]string{"change", "return", "--stage", "review", "--actor", "agent:session-3:copilot", "--target", "implementation",
		"--reason", "Tests missing", "--at", "2026-12-09T12:33:00Z", "--dry-run"}, common...)...)
	if code != 0 || !strings.Contains(out, " return review, target implementation)\n") {
		t.Fatalf("return effect: %d %s", code, out)
	}
}
