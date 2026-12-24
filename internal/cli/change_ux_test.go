package cli

// Guidance of the change commands (G1 §8.1): parent policy layers, the default change of status and
// check, the resume text, the takeover time of a held claim, hints after refusals, warnings and notes.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/g1/g1test"
)

func TestChangeParentPolicy(t *testing.T) {
	tr := g1test.New(t)
	tr.Write()
	parent := tr.Path("org/parent.json")
	tr.WriteFile("org/parent.json", tr.PolicyBytes) // a parent equal to the policy weakens nothing
	weak := g1test.Policy(t)
	weak["finalGate"].(map[string]any)["minApprovals"] = map[string]any{"low": 3, "medium": 3, "high": 3}
	b, _ := json.Marshal(weak)
	tr.WriteFile("org/strict.json", b) // the repository policy weakens this parent
	merge := []string{"--repo", tr.Path("head"), "--change", g1test.ChangeID, "--policy", tr.Path("trusted/policy.json"),
		"--policy-path", g1test.PolicyRel, "--subject", tr.Path("subject.json"), "--checks", tr.Path("checks.json"), "--at", "2026-12-09T12:30:00Z"}

	code, out, _ := runCLI(t, append([]string{"change", "check", "--parent-policy", parent}, merge...)...)
	if code != 4 || strings.Count(out, "\nlayer acme 1 ") != 2 {
		t.Fatalf("check with a parent: %d\n%s", code, out)
	}
	code, out, _ = runCLI(t, append([]string{"change", "status", "--parent-policy", tr.Path("org/strict.json")}, merge...)...)
	if code != 4 || !strings.Contains(out, "finding POL-LAYER-WEAKENED ") {
		t.Fatalf("status with a weakened parent: %d\n%s", code, out)
	}
	// approve signs the final gate subject that binds the parent digest, as gate subject computes it.
	key := tr.Path(tr.KeyFile("ayse"))
	code, out, _ = runCLI(t, append([]string{"change", "approve", "--gate", "g-final", "--approver", "ayse", "--key", key, "--reason", "Final",
		"--parent-policy", parent, "--dry-run"}, merge...)...)
	tr.Request["parentPolicies"] = []any{"org/parent.json"}
	tr.WriteFile("request.json", mustJSON(t, tr.Request))
	_, subj, _ := runCLI(t, "gate", "subject", tr.Path("request.json"))
	line := ""
	for _, l := range strings.Split(subj, "\n") {
		if strings.HasPrefix(l, "gate g-final ") {
			line = l
		}
	}
	if code != 0 || line == "" || !strings.Contains(out, "\n"+line+"\n") {
		t.Fatalf("approve with a parent: %d\n%s\nsubject: %s", code, out, subj)
	}
	code, out, _ = runCLI(t, append([]string{"change", "approve", "--gate", "g-final", "--approver", "ayse", "--key", key, "--reason", "Final",
		"--parent-policy", tr.Path("org/strict.json"), "--dry-run"}, merge...)...)
	if code != 4 || !strings.Contains(out, "finding POL-LAYER-WEAKENED ") {
		t.Fatalf("approve with a weakened parent: %d\n%s", code, out)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestChangeStatusDefaultChange(t *testing.T) {
	tr, common := changeTree(t)
	noChange := []string{"--repo", tr.Path("head"), "--policy", tr.Path("head/" + g1test.PolicyRel), "--policy-path", g1test.PolicyRel, "--at", "2026-12-09T09:00:00Z"}
	code, out, _ := runCLI(t, append([]string{"change", "status"}, noChange...)...)
	_, want, _ := runCLI(t, append(append([]string{"change", "status"}, common...), "--at", "2026-12-09T09:00:00Z")...)
	if code != 0 || out != want {
		t.Fatalf("the only change: %d\n%s\nwant\n%s", code, out, want)
	}
	// A second change: status names both; writing commands still need --change.
	tr.WriteFile("head/.ai/changes/chg-0002/change.json", changeFile(t, tr))
	code, _, errOut := runCLI(t, append([]string{"change", "check"}, noChange...)...)
	if code != 2 || !strings.Contains(errOut, "missing --change: several changes exist (most recently modified record first): chg-000") ||
		!strings.Contains(errOut, "chg-0001") || !strings.Contains(errOut, "chg-0002") {
		t.Fatalf("several changes: %d %q", code, errOut)
	}
	empty := t.TempDir()
	code, _, errOut = runCLI(t, "change", "status", "--repo", empty)
	if code != 2 || !strings.Contains(errOut, "missing --change: no change record under ") || !strings.Contains(errOut, "pass --repo") {
		t.Fatalf("no change: %d %q", code, errOut)
	}
}
