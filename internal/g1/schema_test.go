package g1

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/barisakdas/aip/internal/structural"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

var sourceDir = filepath.Join("..", "..", "protocol", "governance", "g1")

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func decode(t *testing.T, data []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestFixtures(t *testing.T) {
	var manifest struct {
		Fixtures []struct {
			File          string `json:"file"`
			SchemaVersion string `json:"schemaVersion"`
			Expectation   string `json:"expectation"`
			Reason        string `json:"reason"`
		} `json:"fixtures"`
	}
	if err := json.Unmarshal(readFile(t, filepath.Join(sourceDir, "fixture-manifest.json")), &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Fixtures) == 0 {
		t.Fatal("empty fixture manifest")
	}
	valid := map[string]int{}
	invalid := map[string]int{}
	listed := map[string]bool{}
	for _, f := range manifest.Fixtures {
		if f.Reason == "" || listed[f.File] {
			t.Errorf("%s: missing reason or duplicate entry", f.File)
		}
		listed[f.File] = true
		diags, err := Validate(f.SchemaVersion, decode(t, readFile(t, filepath.Join(sourceDir, filepath.FromSlash(f.File)))))
		if err != nil {
			t.Errorf("%s: %v", f.File, err)
			continue
		}
		switch f.Expectation {
		case "valid":
			valid[f.SchemaVersion]++
			if len(diags) != 0 {
				t.Errorf("%s: expected valid, got %+v", f.File, diags)
			}
		case "schema-invalid":
			invalid[f.SchemaVersion]++
			if len(diags) == 0 {
				t.Errorf("%s: expected schema-invalid, got valid", f.File)
			}
		default:
			t.Errorf("%s: unknown expectation %q", f.File, f.Expectation)
		}
	}
	for _, tok := range Tokens() {
		if valid[tok] == 0 || invalid[tok] < 4 {
			t.Errorf("%s: %d valid, %d invalid fixtures", tok, valid[tok], invalid[tok])
		}
	}
	entries, err := os.ReadDir(filepath.Join(sourceDir, "fixtures"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !listed["fixtures/"+e.Name()] {
			t.Errorf("fixture %s is not in the manifest", e.Name())
		}
	}
}

func TestTokens(t *testing.T) {
	want := []string{"g1-approval-1", "g1-attestations-1", "g1-change-1", "g1-checks-1", "g1-event-request-1", "g1-policy-1", "g1-request-1", "g1-sign-request-1", "g1-subject-1"}
	got := Tokens()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("tokens %v, want %v", got, want)
	}
	if _, err := Validate("g1-policy-2", map[string]any{}); err == nil {
		t.Fatal("unknown token accepted")
	}
}

func TestDiagnosticsSorted(t *testing.T) {
	diags, err := Validate("g1-checks-1", map[string]any{"schemaVersion": "g1-checks-1", "headTree": "x", "results": "y", "z": 1})
	if err != nil || len(diags) < 2 {
		t.Fatalf("diags=%v err=%v", diags, err)
	}
	for i := 1; i < len(diags); i++ {
		if diags[i-1].InstancePath > diags[i].InstancePath {
			t.Fatalf("diagnostics not sorted: %+v", diags)
		}
	}
}

// TestCatalogCopyMatchesSource keeps the embedded copy byte-identical to protocol/governance/g1.
func TestCatalogCopyMatchesSource(t *testing.T) {
	entries, err := catalogFS.ReadDir("catalog/schemas")
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadDir(filepath.Join(sourceDir, "schemas"))
	if err != nil {
		t.Fatal(err)
	}
	if len(original) != len(entries) {
		t.Fatalf("schema count: embedded %d, source %d", len(entries), len(original))
	}
	files := []string{"catalog.json"}
	for _, e := range entries {
		files = append(files, "schemas/"+e.Name())
	}
	for _, f := range files {
		embedded, err := catalogFS.ReadFile("catalog/" + f)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(embedded, readFile(t, filepath.Join(sourceDir, filepath.FromSlash(f)))) {
			t.Errorf("%s differs from protocol/governance/g1", f)
		}
	}
}

func TestSchemasAgainstMetaschema(t *testing.T) {
	var cat struct {
		Resources map[string]string `json:"resources"`
	}
	if err := json.Unmarshal(readFile(t, filepath.Join(sourceDir, "catalog.json")), &cat); err != nil {
		t.Fatal(err)
	}
	if len(cat.Resources) != 9 {
		t.Fatalf("expected 9 schema resources, got %d", len(cat.Resources))
	}
	meta, err := jsonschema.NewCompiler().Compile(draft2020)
	if err != nil {
		t.Fatal(err)
	}
	for uri, rel := range cat.Resources {
		doc := decode(t, readFile(t, filepath.Join(sourceDir, filepath.FromSlash(rel))))
		if err := meta.Validate(doc); err != nil {
			t.Errorf("%s: metaschema: %v", uri, err)
		}
		checkShape(t, uri, "", doc)
	}
}

// checkShape pins the house rules: no "format", every object schema closed, arrays bounded.
func checkShape(t *testing.T, uri, ptr string, v any) {
	t.Helper()
	switch n := v.(type) {
	case map[string]any:
		if _, ok := n["format"]; ok {
			t.Errorf("%s%s: format keyword", uri, ptr)
		}
		if n["type"] == "object" {
			if n["additionalProperties"] != false {
				t.Errorf("%s%s: object is not closed", uri, ptr)
			}
		}
		if n["type"] == "array" {
			if _, ok := n["maxItems"]; !ok {
				t.Errorf("%s%s: unbounded array", uri, ptr)
			}
		}
		for k, c := range n {
			checkShape(t, uri, ptr+"/"+k, c)
		}
	case []any:
		for i, c := range n {
			checkShape(t, uri, ptr+"/"+string(rune('0'+i%10)), c)
		}
	}
}

func TestCandidateNamespaceDisjointFromCore(t *testing.T) {
	cat := decodeMap(t, readFile(t, filepath.Join(sourceDir, "catalog.json")))
	for uri := range cat["resources"].(map[string]any) {
		if !strings.HasPrefix(uri, "urn:aip:candidate:g1:") || strings.HasPrefix(uri, "urn:aip:schema:") || strings.HasPrefix(uri, "urn:aip:candidate:p1:") {
			t.Errorf("%s is outside the g1 candidate namespace", uri)
		}
	}
	head := `{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":`
	// A Core URN resource in the candidate catalog is refused.
	core := fstest.MapFS{
		"catalog.json": {Data: []byte(`{"uriPrefix":"urn:aip:candidate:g1:","artifacts":[{"artifact":"x","schemaVersion":"x-1","schema":"urn:aip:schema:x:1"}],"resources":{"urn:aip:schema:x:1":"x.json"}}`)},
		"x.json":       {Data: []byte(head + `"urn:aip:schema:x:1","type":"object"}`)},
	}
	if _, err := loadCatalog(core, regexTimeout); err == nil {
		t.Fatal("candidate loader accepted a Core urn:aip:schema: resource")
	}
	// A candidate schema referencing a Core URN is refused.
	ref := fstest.MapFS{
		"catalog.json": {Data: []byte(`{"uriPrefix":"urn:aip:candidate:g1:","artifacts":[{"artifact":"x","schemaVersion":"x-1","schema":"urn:aip:candidate:g1:x:1"}],"resources":{"urn:aip:candidate:g1:x:1":"x.json"}}`)},
		"x.json":       {Data: []byte(head + `"urn:aip:candidate:g1:x:1","$ref":"urn:aip:schema:common:1"}`)},
	}
	if _, err := loadCatalog(ref, regexTimeout); err == nil {
		t.Fatal("candidate schema referencing a Core URN was accepted")
	}
	// The Core offline loader refuses a g1 candidate resource.
	g1 := fstest.MapFS{
		"catalog.json": {Data: []byte(`{"artifacts":[{"artifact":"x","schemaVersion":"x-1","schema":"urn:aip:candidate:g1:x:1"}],"resources":{"urn:aip:candidate:g1:x:1":"x.json"}}`)},
		"x.json":       {Data: []byte(head + `"urn:aip:candidate:g1:x:1","type":"object"}`)},
	}
	if _, err := structural.LoadOfflineCatalog(g1); err == nil {
		t.Fatal("Core offline loader accepted a g1 candidate resource")
	}
}

func decodeMap(t *testing.T, data []byte) map[string]any {
	t.Helper()
	m, ok := decode(t, data).(map[string]any)
	if !ok {
		t.Fatal("not an object")
	}
	return m
}

func TestLoaderIsOffline(t *testing.T) {
	head := `{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"urn:aip:candidate:g1:x:1",`
	catalog := `{"uriPrefix":"urn:aip:candidate:g1:","artifacts":[{"artifact":"x","schemaVersion":"x-1","schema":"urn:aip:candidate:g1:x:1"}],"resources":{"urn:aip:candidate:g1:x:1":"x.json"}}`
	for name, body := range map[string]string{
		"http":     `"$ref":"https://example.com/s.json"}`,
		"file":     `"$ref":"file:///etc/s.json"}`,
		"relative": `"$ref":"other.json"}`,
		"unknown":  `"$ref":"urn:aip:candidate:g1:missing:1"}`,
	} {
		fsys := fstest.MapFS{"catalog.json": {Data: []byte(catalog)}, "x.json": {Data: []byte(head + body)}}
		if _, err := loadCatalog(fsys, regexTimeout); err == nil {
			t.Errorf("%s reference was accepted", name)
		}
	}
	if _, err := (refuseLoader{}).Load("https://example.com/x"); err == nil {
		t.Fatal("refuseLoader loaded a URL")
	}
}
