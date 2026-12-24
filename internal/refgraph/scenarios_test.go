package refgraph

// Golden scenarios from testdata/scenarios.json; expected Reports in testdata/scenarios.golden.json.
// Regenerate with: go test ./internal/refgraph -run TestScenarios -update (then review the diff).

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/scenarios.golden.json")

var targetNames = map[string]Target{
	"file": TargetFile, "missing": TargetMissing, "not-file": TargetNotFile, "link": TargetLink,
	"case-mismatch": TargetCaseMismatch, "case-collision": TargetCaseCollision, "escape": TargetEscape,
	"unreadable": TargetUnreadable, "nested-project": TargetNestedProject, "vcs-boundary": TargetVCSBoundary, "limit": TargetLimit,
}

type scenarioFile struct {
	Scenarios []struct {
		Name      string `json:"name"`
		Artifacts []struct {
			Path     string         `json:"path"`
			Family   string         `json:"family"`
			Instance map[string]any `json:"instance"`
		} `json:"artifacts"`
		Rejected []string          `json:"rejected"`
		Targets  map[string]string `json:"targets"`
	} `json:"scenarios"`
}

type namedReport struct {
	Name   string `json:"name"`
	Report Report `json:"report"`
}

func TestScenarios(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "scenarios.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sf scenarioFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		t.Fatal(err)
	}
	var got []namedReport
	for _, s := range sf.Scenarios {
		fs := files{}
		for p, name := range s.Targets {
			tg, ok := targetNames[name]
			if !ok {
				t.Fatalf("%s: unknown target %q", s.Name, name)
			}
			fs[p] = tg
		}
		in := Input{Rejected: s.Rejected}
		for _, a := range s.Artifacts {
			in.Artifacts = append(in.Artifacts, Artifact{a.Path, a.Family, a.Instance})
		}
		got = append(got, namedReport{s.Name, Analyze(in, fs)})
	}
	b, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	golden := filepath.Join("testdata", "scenarios.golden.json")
	if *update {
		if err := os.WriteFile(golden, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), b) {
		t.Fatalf("golden mismatch; run with -update and review\n%s", b)
	}
}
