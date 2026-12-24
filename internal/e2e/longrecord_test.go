//go:build !aip_verifier_only

package e2e

// A change record that outgrows the YAML limits (D3: 65,536 bytes, 2,048 parser events), driven only by
// change commands: the refusal names the way out, `change convert --format json` moves the record to
// change.json (1 MiB, up to the lifecycle's 2,000 events), and the change continues to a passing check.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthoringLongRecordConvert(t *testing.T) {
	a := newAuthoring(t, "medium")
	a.start()
	analysis := a.actor("analysis")
	entries := 2 // one decision, no event yet; counted as decisions + events
	refusal := ""
	for i := 0; i < 400 && refusal == ""; i++ {
		steps := [][]string{
			{"decision", "add", "--kind", "decision", "--stage", "design", "--text", fmt.Sprintf("Decision %d of a long design discussion.", i)},
			{"claim", "--stage", "analysis", "--actor", analysis},
			{"release", "--stage", "analysis", "--actor", analysis, "--reason", "Paused to answer a question"},
		}
		for _, s := range steps {
			code, out := a.change(s[:indexFlag(s)], s[indexFlag(s):]...)
			if code != 0 {
				refusal = out
				break
			}
			entries++
		}
	}
	if refusal == "" {
		t.Fatal("the YAML record never reached its limit")
	}
	if entries < 100 || !strings.Contains(refusal, "finding CHG-RECORD-TOO-LARGE-FOR-YAML ref=change") ||
		!strings.Contains(refusal, "hint: the record no longer fits a YAML change file") || !strings.Contains(refusal, "aip change convert --change chg-0001 --format json once") {
		t.Fatalf("refusal after %d entries:\n%s", entries, refusal)
	}
	// Nothing was written by the refusal; the conversion is explicit and one-way.
	dir := filepath.Join(a.head, filepath.FromSlash(a.r.ChangeDir()))
	if _, err := os.Stat(filepath.Join(dir, "change.json")); !os.IsNotExist(err) {
		t.Fatalf("the refusal wrote change.json: %v", err)
	}
	if code, out := a.change([]string{"convert"}, "--format", "yaml"); code != 4 || !strings.Contains(out, "finding CHG-ARG-INVALID path=--format") {
		t.Fatalf("convert to yaml: %d\n%s", code, out)
	}
	code, out := a.change([]string{"convert"}, "--format", "json", "--dry-run")
	if code != 0 || !strings.Contains(out, "would write .ai/changes/chg-0001/change.json (converted from change.yaml)") ||
		!strings.Contains(out, "would remove .ai/changes/chg-0001/change.yaml") {
		t.Fatalf("convert dry-run: %d\n%s", code, out)
	}
	out = a.must([]string{"convert"}, "--format", "json")
	if !strings.Contains(out, "wrote .ai/changes/chg-0001/change.json (converted from change.yaml)\nremoved .ai/changes/chg-0001/change.yaml (replaced by change.json)") {
		t.Fatalf("convert: %s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "change.yaml")); !os.IsNotExist(err) {
		t.Fatalf("change.yaml still exists: %v", err)
	}
	if code, out := a.change([]string{"convert"}, "--format", "json"); code != 4 || !strings.Contains(out, "finding CHG-ARG-INVALID path=--format") ||
		!strings.Contains(out, "a record that is change.json already is left as it is") {
		t.Fatalf("second convert: %d\n%s", code, out)
	}
	// The change continues past the old failure point and reaches pass.
	for _, s := range stageOrder {
		a.work(s)
	}
	p := plan("medium")
	a.approve("g-analysis", p["g-analysis"][0])
	a.approve("g-design", p["g-design"][0])
	a.approveTree("g-review", p["g-review"][0])
	a.approveTree("g-final", p["g-final"][0])
	wantPass(t, a.gateCheck())
	b, err := os.ReadFile(filepath.Join(dir, "change.json"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), `"seq": `); n < 2*len(stageOrder)+60 {
		t.Fatalf("only %d events in the record", n)
	}
}

// indexFlag is the index of the first flag of a change command's words.
func indexFlag(s []string) int {
	for i, w := range s {
		if strings.HasPrefix(w, "--") {
			return i
		}
	}
	return len(s)
}
