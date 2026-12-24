package cli

// aip resume check against the internal/resumecheck reference fixtures (read in place): the same
// code list as the library, exit 4 where the experimental tool returned 3 (and 2 for bad JSON).

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/resumecheck"
)

type resumeOutput struct {
	Command string      `json:"command"`
	OK      bool        `json:"ok"`
	Data    *resumeData `json:"data"`
	Error   *diagnostic `json:"error"`
}

func resumeJSON(t *testing.T, path string) ([]string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run([]string{"--json", "resume", "check", path}, &out, &errOut)
	if (code != 0 && code != 4) || errOut.Len() != 0 {
		t.Fatalf("exit %d stderr %q", code, errOut.String())
	}
	var o resumeOutput
	if err := json.Unmarshal(out.Bytes(), &o); err != nil || o.Data == nil {
		t.Fatalf("output %q: %v", out.String(), err)
	}
	d := o.Data
	if o.Command != "resume check" || o.OK != (code == 0) || (o.Error == nil) != (code == 0) || d.Coverage != "supplied-snapshot-only" ||
		d.Authorized || d.Consistent != (code == 0) || d.Codes == nil || (len(d.Codes) == 0) != (code == 0) {
		t.Fatalf("envelope %q", out.String())
	}
	if strings.Contains(out.String(), filepath.Base(path)) {
		t.Fatalf("path echoed: %q", out.String())
	}
	return d.Codes, code
}

type semanticFixture struct {
	ID       string          `json:"id"`
	Input    json.RawMessage `json:"input"`
	Expected []string        `json:"expected"`
}

func semanticFixtures(t *testing.T) []semanticFixture {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, "internal", "resumecheck", "testdata", "ic10-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Semantic []semanticFixture `json:"semantic"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f.Semantic
}

var preSemantic = map[string]bool{"RES-HANDOFF-SCHEMA-INVALID": true, "RES-CLAIM-SCHEMA-INVALID": true}

// TestResumeReferenceFixtures: every reference fixture gives the library's code list through the
// command. Where both artifacts pass the schemas it is the fixture's expected list (as in
// internal/resumecheck TestReferenceFixtures); otherwise a schema code that rejects before semantics.
func TestResumeReferenceFixtures(t *testing.T) {
	dir := t.TempDir()
	compared, rejectedEarly := 0, 0
	for _, f := range semanticFixtures(t) {
		path := writeInput(t, dir, "snapshot.json", f.Input)
		codes, code := resumeJSON(t, path)
		library, libExit := resumecheck.Check(bytes.NewReader(f.Input))
		if !reflect.DeepEqual(codes, library) || code != libExit {
			t.Fatalf("%s: command %v/%d, library %v/%d", f.ID, codes, code, library, libExit)
		}
		// resumeJSON already requires exit 4 exactly when the list is non-empty.
		if len(codes) == 1 && preSemantic[codes[0]] && !reflect.DeepEqual(codes, f.Expected) {
			rejectedEarly++
			continue
		}
		if !reflect.DeepEqual(codes, f.Expected) {
			t.Fatalf("%s: codes %v, expected %v", f.ID, codes, f.Expected)
		}
		compared++
	}
	t.Logf("semantic comparisons=%d; rejected before semantics=%d", compared, rejectedEarly)
	if compared == 0 {
		t.Fatal("no fixture compared")
	}
}

// TestResumeSchemaGate ports the deleted cmd/aip-resume-check process test: three positive
// controls and eight schema rejections, now exit 4 instead of 3.
func TestResumeSchemaGate(t *testing.T) {
	dir := t.TempDir()
	checked := 0
	for _, f := range semanticFixtures(t) {
		if f.ID != "sem-res-fresh" && f.ID != "sem-res-recovered-earlier-handoff" && f.ID != "sem-res-recovered-new-handoff" {
			continue
		}
		for _, field := range []string{"", "activeScope", "resumeChecks", "approvalReference"} {
			if field == "approvalReference" && f.ID == "sem-res-fresh" {
				continue
			}
			var input map[string]any
			d := json.NewDecoder(bytes.NewReader(f.Input))
			d.UseNumber()
			if err := d.Decode(&input); err != nil {
				t.Fatal(err)
			}
			want, wantCodes := 0, []string{}
			switch field {
			case "activeScope", "resumeChecks":
				delete(input["handoff"].(map[string]any), field)
				want, wantCodes = 4, []string{"RES-HANDOFF-SCHEMA-INVALID"}
			case "approvalReference":
				delete(input["current"].(map[string]any)["claim"].(map[string]any)["recovery"].(map[string]any), field)
				want, wantCodes = 4, []string{"RES-CLAIM-SCHEMA-INVALID"}
			}
			raw, _ := json.Marshal(input)
			codes, code := resumeJSON(t, writeInput(t, dir, "snapshot.json", raw))
			if code != want || !reflect.DeepEqual(codes, wantCodes) {
				t.Fatalf("%s/%s: exit %d codes %v", f.ID, field, code, codes)
			}
			checked++
		}
	}
	if checked != 11 {
		t.Fatalf("checked %d cases; want 3 positive controls and 8 schema rejections", checked)
	}
}

func TestResumeTransport(t *testing.T) {
	dir := t.TempDir()
	invalid := []string{"RES-INPUT-INVALID"}
	for name, content := range map[string]string{
		"empty.json":     "",
		"dup.json":       `{"current":{},"current":{}}`,
		"array.json":     "[]",
		"trailing.json":  "{} {}",
		"utf8.json":      "\xff",
		"surrogate.json": `{"x":"\ud800"}`,
		"deep.json":      strings.Repeat("[", resumecheck.MaxDepth+2) + strings.Repeat("]", resumecheck.MaxDepth+2),
		"big.json":       strings.Repeat(" ", resumecheck.MaxInputBytes+1),
	} {
		if codes, code := resumeJSON(t, writeInput(t, dir, name, []byte(content))); code != 4 || !reflect.DeepEqual(codes, invalid) {
			t.Fatalf("%s: exit %d codes %v", name, code, codes)
		}
	}
	unreadable := []string{"RES-INPUT-UNREADABLE"}
	if err := os.Mkdir(filepath.Join(dir, "folder.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "missing.json"), filepath.Join(dir, "folder.json"), filepath.Join(dir, "missing", "x.json")} {
		if codes, code := resumeJSON(t, path); code != 4 || !reflect.DeepEqual(codes, unreadable) {
			t.Fatalf("%q: exit %d codes %v", path, code, codes)
		}
	}
	// RES-CHECK-ERROR (resumecheck exit 1) is internal_error, exit 1, with no result object.
	d := defaultDeps()
	d.resume = func(*deps, string) ([]string, int) { return []string{"RES-CHECK-ERROR"}, resumecheck.ExitError }
	runGoldenWith(t, d, []string{"resume", "check", td + "resume-consistent.json"}, 1, gInternalText)
	runGoldenWith(t, d, []string{"--json", "resume", "check", td + "resume-consistent.json"}, 1, gEnv("null", "null", gInternalErr))
}
