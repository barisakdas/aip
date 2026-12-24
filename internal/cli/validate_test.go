package cli

// aip validate against the existing Accepted fixtures, read in place and never written:
// the S6 structural instances and dispatch tokens, and the S7 raw-byte load cases.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/barisakdas/aip/internal/structural"
)

const repoRoot = "../.."

var yamlFamilies = map[string]bool{"project-config": true, "specification-reference": true, "required-check": true}

type validateOutput struct {
	Command string        `json:"command"`
	OK      bool          `json:"ok"`
	Data    *validateData `json:"data"`
	Error   *diagnostic   `json:"error"`
}

// validateJSON runs "aip --json validate path" in process and checks the stream and exit rules.
func validateJSON(t *testing.T, path string) (validateData, int) {
	t.Helper()
	return validateJSONWith(t, defaultDeps(), path)
}

// validateJSONWith is validateJSON with the test's own dependencies.
func validateJSONWith(t *testing.T, d *deps, path string) (validateData, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := d.run([]string{"--json", "validate", path}, &out, &errOut)
	if (code != 0 && code != 4) || errOut.Len() != 0 {
		t.Fatalf("exit %d stderr %q", code, errOut.String())
	}
	var o validateOutput
	if err := json.Unmarshal(out.Bytes(), &o); err != nil || o.Data == nil {
		t.Fatalf("output %q: %v", out.String(), err)
	}
	if o.Command != "validate" || o.OK != (code == 0) || (o.Error == nil) != (code == 0) || o.Data.Coverage != "structural-only" || o.Data.Diagnostics == nil {
		t.Fatalf("envelope %q", out.String())
	}
	if (o.Data.Result == "valid") != (code == 0) {
		t.Fatalf("result %q with exit %d", o.Data.Result, code)
	}
	if dir := filepath.Dir(path); bytes.Contains(out.Bytes(), []byte(filepath.Base(path))) || len(dir) > 1 && bytes.Contains(out.Bytes(), []byte(dir)) {
		t.Fatalf("path echoed: %q", out.String())
	}
	return *o.Data, code
}

func family(d validateData) string {
	if d.Family == nil {
		return ""
	}
	return *d.Family
}

func writeInput(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestValidateS7 replays every S7 load case. Expectations follow D07-R2 dispatch: a parse reject
// is structural-reject with the same code; an unsupported token is unsupported-version; a family
// the extension cannot carry is form-mismatch; otherwise the S7 schema outcome for that family.
func TestValidateS7(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, "protocol", "contracts", "b01-slice-07", "fixtures", "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			ID, Family, Form, Input string
			Expect                  struct{ Parse, Schema string }
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	counts := map[string]int{}
	for _, c := range f.Cases {
		data, err := base64.StdEncoding.DecodeString(c.Input)
		if err != nil {
			t.Fatal(err)
		}
		name := "input.yaml"
		if c.Form == "markdown" {
			name = "input.md"
		}
		fits := (c.Form == "markdown") == (c.Family == "story")
		d, _ := validateJSON(t, writeInput(t, dir, name, data))
		var want validateData
		switch {
		case c.Expect.Parse != "ok":
			if d.Result != "structural-reject" || len(d.Diagnostics) != 1 || d.Diagnostics[0].Code != c.Expect.Parse || d.Family != nil {
				t.Fatalf("%s: %+v, want %s", c.ID, d, c.Expect.Parse)
			}
			counts["structural-reject"]++
			continue
		case c.Expect.Schema == "family-mismatch":
			// Dispatch picks the family the token names; S7 scores it against another family.
			if d.Result == "structural-reject" || d.Result == "unsupported-version" {
				t.Fatalf("%s: %+v", c.ID, d)
			}
			counts["dispatched-elsewhere"]++
			continue
		case c.Expect.Schema == "unsupported":
			want = rejected("unsupported-version", finding{"SCHEMA-VERSION-UNSUPPORTED", "/schemaVersion"})
		case !fits:
			want = rejected("form-mismatch", finding{"FORM-FAMILY-MISMATCH", "/schemaVersion"})
		case c.Expect.Schema == "ok":
			want = rejected("valid")
		default:
			if d.Result != "schema-invalid" || family(d) != c.Family || len(d.Diagnostics) == 0 {
				t.Fatalf("%s: %+v", c.ID, d)
			}
			counts["schema-invalid"]++
			continue
		}
		if want.Result == "valid" {
			want.Family = &c.Family
		}
		if !reflect.DeepEqual(d, want) {
			t.Fatalf("%s: %+v, want %+v", c.ID, d, want)
		}
		counts[want.Result]++
	}
	t.Logf("S7 cases=%d %v", len(f.Cases), counts)
	for _, r := range []string{"valid", "structural-reject", "schema-invalid", "unsupported-version", "form-mismatch"} {
		if counts[r] == 0 {
			t.Fatalf("no S7 case reached %s", r)
		}
	}
}

// TestValidateS6 writes each S6 instance as a JSON (YAML flow) document in the form its family
// uses, plus each S6 dispatch token, and checks the D07-R2 outcome mapping and sorted keywords.
func TestValidateS6(t *testing.T) {
	dir := filepath.Join(repoRoot, "protocol", "contracts", "b01-slice-06")
	var catalog struct {
		Artifacts []struct{ Artifact, SchemaVersion string }
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "catalog.json")); err != nil || json.Unmarshal(raw, &catalog) != nil {
		t.Fatal("S6 catalog unreadable")
	}
	tokens := map[string]string{}
	for _, a := range catalog.Artifacts {
		tokens[a.SchemaVersion] = a.Artifact
	}
	raw, err := os.ReadFile(filepath.Join(dir, "fixtures", "structural.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			ID, Family      string
			Input           json.RawMessage
			ExpectedValid   bool
			ExpectedKeyword *string
		}
		Dispatch []struct {
			ID            string
			SchemaVersion json.RawMessage
			Expected      string
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	doc := func(fam string, instance []byte) string {
		var b bytes.Buffer
		if err := json.Compact(&b, instance); err != nil {
			t.Fatal(err)
		}
		b.WriteByte('\n')
		if fam == "story" {
			return writeInput(t, tmp, "input.md", append(append([]byte("---\n"), b.Bytes()...), "---\n"...))
		}
		return writeInput(t, tmp, "input.yaml", b.Bytes())
	}
	counts := map[string]int{}
	for _, c := range f.Cases {
		var head struct{ SchemaVersion any }
		json.Unmarshal(c.Input, &head)
		token, _ := head.SchemaVersion.(string)
		dispatched, known := tokens[token]
		d, _ := validateJSON(t, doc(c.Family, c.Input))
		switch {
		case !known:
			if d.Result != "unsupported-version" {
				t.Fatalf("%s: %+v", c.ID, d)
			}
		case dispatched != c.Family:
			if d.Result == "valid" && family(d) != dispatched {
				t.Fatalf("%s: %+v", c.ID, d)
			}
		case c.ExpectedValid:
			if d.Result != "valid" || family(d) != c.Family || len(d.Diagnostics) != 0 {
				t.Fatalf("%s: %+v", c.ID, d)
			}
		default:
			if d.Result != "schema-invalid" || family(d) != c.Family || len(d.Diagnostics) == 0 {
				t.Fatalf("%s: %+v", c.ID, d)
			}
			var keywords []string
			for _, x := range d.Diagnostics {
				if x.Code != "SCHEMA-KEYWORD" {
					t.Fatalf("%s: %+v", c.ID, d)
				}
				keywords = append(keywords, x.Location)
			}
			for i := 1; i < len(keywords); i++ {
				if keywords[i-1] >= keywords[i] {
					t.Fatalf("%s: keywords not sorted: %v", c.ID, keywords)
				}
			}
			if c.ExpectedKeyword != nil && !containsString(keywords, *c.ExpectedKeyword) {
				t.Fatalf("%s: keywords %v lack %s", c.ID, keywords, *c.ExpectedKeyword)
			}
		}
		counts[d.Result]++
	}
	for _, x := range f.Dispatch {
		for _, fam := range []string{"story", "project-config"} {
			d, _ := validateJSON(t, doc(fam, []byte(`{"schemaVersion":`+string(x.SchemaVersion)+`}`)))
			want := "schema-invalid" // a dispatched family whose required properties are missing
			switch {
			case x.Expected == "unsupported":
				want = "unsupported-version"
			case (fam == "story") != (x.Expected == "story"):
				want = "form-mismatch"
			}
			if d.Result != want || (want == "schema-invalid" && family(d) != x.Expected) {
				t.Fatalf("%s as %s: %+v, want %s", x.ID, fam, d, want)
			}
			counts["dispatch:"+want]++
		}
	}
	t.Logf("S6 cases=%d dispatch=%d %v", len(f.Cases), len(f.Dispatch), counts)
}

func TestValidateInputBounds(t *testing.T) {
	dir := t.TempDir()
	valid, err := os.ReadFile(td + "valid-project-config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	pad := func(n int) []byte { // a valid document padded with comment lines to exactly n bytes
		b := append([]byte{}, valid...)
		for len(b) < n {
			line := bytes.Repeat([]byte{'x'}, min(80, n-len(b)))
			line[0] = '#'
			line[len(line)-1] = '\n'
			if len(line) == 1 {
				line[0] = '\n'
			}
			b = append(b, line...)
		}
		return b
	}
	big := writeInput(t, dir, "big.yaml", pad(structural.MaxFile+1))
	if fi, _ := os.Stat(big); fi.Size() != 65537 {
		t.Fatalf("size %d", fi.Size())
	}
	if d, code := validateJSON(t, big); code != 4 || !reflect.DeepEqual(d, rejected("structural-reject", finding{"D3-SIZE", "file"})) {
		t.Fatalf("65,537 bytes: %d %+v", code, d)
	}
	huge := writeInput(t, dir, "huge.yaml", pad(4*structural.MaxFile))
	if d, _ := validateJSON(t, huge); d.Result != "structural-reject" || d.Diagnostics[0].Code != "D3-SIZE" {
		t.Fatalf("oversized: %+v", d)
	}
	if d, code := validateJSON(t, writeInput(t, dir, "edge.yaml", pad(structural.MaxFile))); code != 0 || family(d) != "project-config" {
		t.Fatalf("65,536 bytes: %d %+v", code, d)
	}
	if d, code := validateJSON(t, writeInput(t, dir, "empty.yml", nil)); code != 4 || d.Result != "structural-reject" {
		t.Fatalf("empty: %d %+v", code, d)
	}

	unreadable := rejected("input-unreadable")
	if err := os.Mkdir(filepath.Join(dir, "folder.md"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "missing.yaml"), filepath.Join(dir, "folder.md"), filepath.Join(dir, "missing", "x.yml"), "nul\x00.md"} {
		if d, code := validateJSON(t, path); code != 4 || !reflect.DeepEqual(d, unreadable) {
			t.Fatalf("%q: %d %+v", path, code, d)
		}
	}
}

// TestValidatePathNeverEchoed runs every result kind with a distinctive path in both modes.
func TestValidatePathNeverEchoed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "SECRET-DIR-7f3a")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	inputs := map[string]string{"missing.md": ""}
	for _, name := range []string{"valid-story.md", "schema-invalid.yaml", "structural-reject.yaml", "unsupported-version.yaml", "form-mismatch.yaml"} {
		b, err := os.ReadFile(td + name)
		if err != nil {
			t.Fatal(err)
		}
		ext := filepath.Ext(name)
		inputs["SECRET-"+strings.TrimSuffix(name, ext)+ext] = string(b)
	}
	for name, content := range inputs {
		path := filepath.Join(dir, name)
		if name != "missing.md" {
			writeInput(t, dir, name, []byte(content))
		}
		for _, args := range [][]string{{"validate", path}, {"--json", "validate", "--", path}, {"validate", path, "extra"}} {
			var out, errOut bytes.Buffer
			Run(args, &out, &errOut)
			if strings.Contains(out.String()+errOut.String(), "SECRET") {
				t.Fatalf("path echoed for %q", args)
			}
		}
	}
}

// An ECMA-262 match that runs out of time fails closed as structural-reject; other catalog
// failures are internal errors.
func TestValidateCatalogFailures(t *testing.T) {
	d := defaultDeps()
	schema := `{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"urn:aip:schema:story:1","type":"object","properties":{"id":{"type":"string","pattern":"^(a+)+$"}}}`
	fsys := fstest.MapFS{
		"catalog.json":      {Data: []byte(`{"artifacts":[{"artifact":"story","schemaVersion":"aip-story-1","schema":"urn:aip:schema:story:1"}],"resources":{"urn:aip:schema:story:1":"story.schema.json"}}`)},
		"story.schema.json": {Data: []byte(schema)},
	}
	d.loadCatalog = func() (*structural.Catalog, error) { return structural.LoadOfflineCatalog(fsys) }
	path := writeInput(t, t.TempDir(), "slow.md", []byte("---\nschemaVersion: aip-story-1\nid: "+strings.Repeat("a", 4000)+"!\n---\n"))
	if got, code := validateJSONWith(t, d, path); code != 4 || !reflect.DeepEqual(got, rejected("structural-reject", finding{"SCHEMA-REGEX-TIMEOUT", ""})) {
		t.Fatalf("regex timeout: %d %+v", code, got)
	}
	runGoldenWith(t, d, []string{"validate", path}, 4, "aip validate: rejected\nresult: structural-reject\nSCHEMA-REGEX-TIMEOUT\ncoverage: structural-only\n")

	d.loadCatalog = func() (*structural.Catalog, error) { return nil, errors.New("injected") }
	runGoldenWith(t, d, []string{"validate", td + "valid-story.md"}, 1, gInternalText)
	runGoldenWith(t, d, []string{"--json", "validate", td + "valid-story.md"}, 1, gEnv("null", "null", gInternalErr))
	// A structural failure is a result, not an internal error, even with a broken catalog.
	runGoldenWith(t, d, []string{"validate", td + "structural-reject.yaml"}, 4, "aip validate: rejected\nresult: structural-reject\nD3-ALIAS stream\ncoverage: structural-only\n")
}
