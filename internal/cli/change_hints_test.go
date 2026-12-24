package cli

// Refusal hints of the change commands (third local adoption test): the holder of a stage, the state of
// a dependency, a missing reason, an unreadable --source file, a gate whose stages are not submitted,
// the event position of LIF-EVENT-INVALID, a change file that is not YAML, the default change of status
// and check among several, and the CR LF notice. Text only: the JSON envelope and the exits are unchanged.

import (
	"os"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/g1/g1test"
)

func TestChangeYAMLSyntaxHint(t *testing.T) {
	tr, common := changeTree(t)
	os.Remove(tr.ChangeDir() + "/change.json")
	tr.WriteFile("head/"+g1test.ChangeRel+"/change.yaml", []byte("schemaVersion: \"g1-change-1\"\npolicy:\n  policyId: \"acme\"\n  - seq: 1\n"))
	code, out, _ := runCLI(t, append([]string{"change", "status"}, common...)...)
	if code != 4 || !strings.Contains(out, "finding D3-SYNTAX path=\"line 2\" ref=change\n") ||
		!strings.Contains(out, "\nhint: the change file is not valid YAML. The line named is where the enclosing mapping or list starts") {
		t.Fatalf("syntax: %d\n%s", code, out)
	}
}

func TestChangeDefaultChangeBySubject(t *testing.T) {
	tr, _ := changeTree(t)
	tr.WriteFile("head/.ai/changes/chg-0000/change.json", changeFile(t, tr)) // a merged change, history
	repo := []string{"--repo", tr.Path("head"), "--policy", tr.Path("trusted/policy.json"), "--policy-path", g1test.PolicyRel, "--at", "2026-12-09T12:30:00Z"}
	code, _, errOut := runCLI(t, append([]string{"change", "status"}, repo...)...)
	if code != 2 || !strings.Contains(errOut, "missing --change: several changes exist (most recently modified record first): chg-0000, chg-0001\n") ||
		!strings.Contains(errOut, "hint: pass --change <id>. Merged changes stay under .ai/changes/ as history") {
		t.Fatalf("several: %d %q", code, errOut)
	}
	// The subject adds .ai/changes/chg-0001/change.json: status selects it.
	tr.Subject["changedPaths"] = []any{map[string]any{"status": "A", "path": g1test.ChangeRel + "/change.json"}, map[string]any{"status": "M", "path": "src/app.go"}}
	tr.Write()
	tr.WriteFile("head/.ai/changes/chg-0000/change.json", changeFile(t, tr))
	code, out, errOut := runCLI(t, append([]string{"change", "status", "--subject", tr.Path("subject.json"), "--checks", tr.Path("checks.json")}, repo...)...)
	if code == 2 || !strings.Contains(out, "\nchange: "+g1test.ChangeID+"\n") {
		t.Fatalf("by subject: %d %s %q", code, out, errOut)
	}
}

func TestChangeCRLFNotice(t *testing.T) {
	tr, common := changeTree(t)
	b := changeFile(t, tr)
	tr.WriteFile("head/"+g1test.ChangeRel+"/change.json", append(b, "\r\n"...)) // the fixture record is one line
	code, out, _ := runCLI(t, append([]string{"change", "status"}, common...)...)
	if !strings.Contains(out, "\nnotice: "+g1test.ChangeRel+"/change.json has CR LF line endings in this checkout and .gitattributes pins no line endings") {
		t.Fatalf("crlf: %d\n%s", code, out)
	}
	_, jsonOut, _ := runCLI(t, append([]string{"--json", "change", "status"}, common...)...)
	if strings.Contains(jsonOut, "notice: ") {
		t.Fatalf("the notice is text only: %s", jsonOut)
	}
	tr.WriteFile("head/.gitattributes", []byte(".ai/** text eol=lf\n"))
	if _, out, _ = runCLI(t, append([]string{"change", "status"}, common...)...); strings.Contains(out, "notice: ") {
		t.Fatalf("pinned: %s", out)
	}
}
