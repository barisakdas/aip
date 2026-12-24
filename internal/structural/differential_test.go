package structural

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestDifferentialCorpus compares the package with Python reference results over a generated corpus
// (.ai/verification/bootstrap/b03-slice-01/run-1/tools: corpus.py, then reference.py). It needs
// AIP_B03_CORPUS and AIP_B03_REFERENCE; without them it is skipped, which is not_run, never a pass.
//
// "acceptance" fails on any case where exactly one side accepts, the schema outcome differs, or the
// accepted instances differ. "reject-code" fails on any case both sides reject with different codes.
func TestDifferentialCorpus(t *testing.T) {
	inPath, refPath := os.Getenv("AIP_B03_CORPUS"), os.Getenv("AIP_B03_REFERENCE")
	if inPath == "" || refPath == "" {
		t.Skip("not_run: AIP_B03_CORPUS and AIP_B03_REFERENCE are not set")
	}
	type input struct{ ID, Form, Family, B64 string }
	type row struct{ ID, Parse, Schema, Canon string }
	inputs := readJSONL[input](t, inPath)
	refs := readJSONL[row](t, refPath)
	if len(inputs) != len(refs) {
		t.Fatalf("corpus has %d inputs but %d reference rows", len(inputs), len(refs))
	}
	cat := loadTestCatalog(t)
	classes := map[string]int{}
	examples := map[string][]map[string]string{}
	critical, codeDiffs := 0, 0
	for i, in := range inputs {
		py := refs[i]
		if py.ID != in.ID {
			t.Fatalf("row %d: reference id %q, input id %q", i, py.ID, in.ID)
		}
		data, err := base64.StdEncoding.DecodeString(in.B64)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := evaluate(cat, data, formOf(in.Form), in.Family)
		class := "same"
		switch {
		case got.Parse == py.Parse && got.Schema == py.Schema && got.Canon == py.Canon:
		case strings.HasPrefix(py.Parse, "HARNESS-ERROR:"):
			class = "python-harness-error"
		case got.Parse == "ok" && py.Parse != "ok":
			class, critical = "go-accepts-python-rejects", critical+1
		case got.Parse != "ok" && py.Parse == "ok":
			class, critical = "go-rejects-python-accepts", critical+1
		case got.Parse == "ok" && got.Schema != py.Schema:
			class, critical = "schema-outcome-differs", critical+1
		case got.Parse == "ok":
			class, critical = "instance-differs", critical+1
		default:
			class, codeDiffs = "reject-code "+py.Parse+" -> "+got.Parse, codeDiffs+1
		}
		classes[class]++
		if class != "same" && len(examples[class]) < 6 {
			examples[class] = append(examples[class], map[string]string{"id": in.ID, "b64": in.B64,
				"go": got.Parse + "/" + got.Schema, "python": py.Parse + "/" + py.Schema})
		}
	}
	names := make([]string, 0, len(classes))
	for k := range classes {
		names = append(names, k)
	}
	sort.Strings(names)
	t.Logf("corpus: %d inputs, %d acceptance mismatches, %d reject-code mismatches", len(inputs), critical, codeDiffs)
	for _, k := range names {
		t.Logf("  %6d %s", classes[k], k)
	}
	if dir := os.Getenv("AIP_B03_OUT"); dir != "" {
		summary := map[string]any{"inputs": len(inputs), "classes": classes, "examples": examples,
			"acceptanceMismatches": critical, "rejectCodeMismatches": codeDiffs}
		b, _ := json.MarshalIndent(summary, "", " ")
		name := "corpus-" + strings.TrimSuffix(filepath.Base(inPath), filepath.Ext(inPath)) + ".json"
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("acceptance", func(t *testing.T) {
		if critical > 0 {
			t.Errorf("%d acceptance, schema or instance mismatches", critical)
		}
	})
	t.Run("reject-code", func(t *testing.T) {
		if codeDiffs > 0 {
			t.Errorf("%d cases rejected with a different reason code", codeDiffs)
		}
	})
}
