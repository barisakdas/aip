package p1contracts

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/barisakdas/aip/internal/structural"
)

const protocolDir = "../../protocol"

type conformanceCase struct {
	ID     string `json:"id"`
	Family string `json:"family"`
	Input  struct {
		Kind       string `json:"kind"`
		Path       string `json:"path"`
		Text       string `json:"text"`
		Data       string `json:"data"`
		TotalBytes int    `json:"totalBytes"`
	} `json:"input"`
	Expected struct {
		Parse  string `json:"parse"`
		Schema string `json:"schema"`
	} `json:"expected"`
}

func caseBytes(t *testing.T, protocol fs.FS, c conformanceCase) []byte {
	t.Helper()
	switch c.Input.Kind {
	case "file", "pad":
		data, err := fs.ReadFile(protocol, c.Input.Path)
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		if c.Input.Kind == "pad" {
			data = append(data, []byte(strings.Repeat(" ", c.Input.TotalBytes-len(data)))...)
		}
		return data
	case "text":
		return []byte(c.Input.Text)
	case "base64":
		data, err := base64.StdEncoding.Strict().DecodeString(c.Input.Data)
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		return data
	}
	t.Fatalf("%s: unknown input kind %q", c.ID, c.Input.Kind)
	return nil
}

func meets(parse, schema, wantParse, wantSchema string) bool {
	if parse != wantParse {
		return false
	}
	if wantSchema == "invalid" {
		return schema == "invalid" || schema == "unsupported" || schema == "family-mismatch"
	}
	return schema == wantSchema
}

// TestConformanceCases runs every generated case and, when AIP_P1_RESULTS_OUT names a file,
// writes the canonical result lines that scripts/p1-contracts/p1_check.py compares byte-for-byte.
func TestConformanceCases(t *testing.T) {
	protocol := os.DirFS(protocolDir)
	raw, err := fs.ReadFile(protocol, "governance/p1/conformance/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []conformanceCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) < 150 {
		t.Fatalf("only %d conformance cases; the generated set must not silently shrink", len(file.Cases))
	}
	checker, err := NewChecker(protocol)
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(file.Cases, func(i, j int) bool { return file.Cases[i].ID < file.Cases[j].ID })
	var out strings.Builder
	for _, c := range file.Cases {
		parse, schema, err := checker.Check(caseBytes(t, protocol, c), c.Family)
		if err != nil {
			t.Errorf("%s: %v", c.ID, err)
			continue
		}
		fmt.Fprintf(&out, "{\"id\":%q,\"parse\":%q,\"schema\":%q}\n", c.ID, parse, schema)
		if !meets(parse, schema, c.Expected.Parse, c.Expected.Schema) {
			t.Errorf("%s: got parse=%s schema=%s, want parse=%s schema=%s",
				c.ID, parse, schema, c.Expected.Parse, c.Expected.Schema)
		}
	}
	if dest := os.Getenv("AIP_P1_RESULTS_OUT"); dest != "" {
		if err := os.WriteFile(dest, []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCandidateCatalogRefusesCoreURN keeps the candidate and Accepted Core namespaces disjoint.
func TestCandidateCatalogRefusesCoreURN(t *testing.T) {
	schema := `{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"urn:aip:schema:x:1","type":"object"}`
	catalog := `{"uriPrefix":"urn:aip:candidate:p1:","artifacts":[{"artifact":"x","schemaVersion":"x-1",` +
		`"schema":"urn:aip:schema:x:1"}],"resources":{"urn:aip:schema:x:1":"x.json"}}`
	fsys := fstest.MapFS{
		CatalogPath: {Data: []byte(catalog)},
		"x.json":    {Data: []byte(schema)},
	}
	if _, err := NewChecker(fsys); err == nil {
		t.Fatal("candidate loader accepted a Core urn:aip:schema: resource")
	}
}

// TestNamespacesStayDisjoint covers the two other directions: a candidate schema may not reference
// a Core URN, and the Core offline loader refuses a candidate resource.
func TestNamespacesStayDisjoint(t *testing.T) {
	head := `{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":`
	candidate := head + `"urn:aip:candidate:p1:x:1","$ref":"urn:aip:schema:common:1"}`
	catalog := `{"uriPrefix":"urn:aip:candidate:p1:","artifacts":[{"artifact":"x","schemaVersion":"x-1",` +
		`"schema":"urn:aip:candidate:p1:x:1"}],"resources":{"urn:aip:candidate:p1:x:1":"x.json"}}`
	if _, err := NewChecker(fstest.MapFS{
		CatalogPath: {Data: []byte(catalog)},
		"x.json":    {Data: []byte(candidate)},
	}); err == nil {
		t.Fatal("candidate schema referencing a Core URN was accepted")
	}
	core := fstest.MapFS{
		"catalog.json": {Data: []byte(`{"artifacts":[{"artifact":"x","schemaVersion":"x-1",` +
			`"schema":"urn:aip:candidate:p1:x:1"}],"resources":{"urn:aip:candidate:p1:x:1":"x.json"}}`)},
		"x.json": {Data: []byte(head + `"urn:aip:candidate:p1:x:1","type":"object"}`)},
	}
	if _, err := structural.LoadOfflineCatalog(core); err == nil {
		t.Fatal("Core offline loader accepted a candidate urn:aip:candidate:p1: resource")
	}
}

// TestCandidateSchemasAvoidEngineDivergence pins the rules that keep Go and Python equivalent:
// no "format" keyword and no \d, \w, \s or \b regex classes (Unicode-dependent in Python).
func TestCandidateSchemasAvoidEngineDivergence(t *testing.T) {
	protocol := os.DirFS(protocolDir)
	raw, err := fs.ReadFile(protocol, CatalogPath)
	if err != nil {
		t.Fatal(err)
	}
	var cat struct {
		Resources map[string]string `json:"resources"`
	}
	if err := json.Unmarshal(raw, &cat); err != nil {
		t.Fatal(err)
	}
	if len(cat.Resources) != 9 {
		t.Fatalf("candidate catalog lists %d resources, want 9", len(cat.Resources))
	}
	for uri, rel := range cat.Resources {
		data, err := fs.ReadFile(protocol, rel)
		if err != nil {
			t.Fatal(err)
		}
		var doc any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		var walk func(v any, at string)
		walk = func(v any, at string) {
			switch n := v.(type) {
			case map[string]any:
				for k, c := range n {
					if k == "format" {
						t.Errorf("%s%s: format keyword", uri, at)
					}
					if p, ok := c.(string); ok && k == "pattern" {
						for _, class := range []string{`\d`, `\w`, `\s`, `\b`, `\D`, `\W`, `\S`, `\B`} {
							if strings.Contains(p, class) {
								t.Errorf("%s%s/pattern uses %s", uri, at, class)
							}
						}
					}
					walk(c, at+"/"+k)
				}
			case []any:
				for i, c := range n {
					walk(c, fmt.Sprintf("%s/%d", at, i))
				}
			}
		}
		walk(doc, "")
	}
}
