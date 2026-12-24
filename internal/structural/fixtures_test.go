package structural

// Differential tests against the accepted S6/S7/S10 fixtures and the Python reference results. The
// fixture files and reference results are read in place and never written.

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const repoRoot = "../.."

var (
	s6Dir       = filepath.Join(repoRoot, "protocol", "contracts", "b01-slice-06")
	s7Cases     = filepath.Join(repoRoot, "protocol", "contracts", "b01-slice-07", "fixtures", "cases.json")
	s10Cases    = filepath.Join(repoRoot, "protocol", "contracts", "b01-slice-10", "fixtures", "lexical.json")
	run6        = filepath.Join(repoRoot, ".ai", "verification", "bootstrap", "b01-slice-09", "run-6")
	s7Reference = filepath.Join(repoRoot, ".ai", "verification", "bootstrap", "b03-slice-01", "run-1", "python-reference", "s7.jsonl")
)

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("required input missing: %v", err)
	}
	return data
}

// readFixture decodes JSON keeping numbers exact (json.Number), as the schema engine expects.
func readFixture(t *testing.T, path string) map[string]any {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(mustRead(t, path)))
	if err != nil {
		t.Fatal(err)
	}
	return v.(map[string]any)
}

func readJSONL[T any](t *testing.T, path string) []T {
	t.Helper()
	var rows []T
	sc := bufio.NewScanner(bytes.NewReader(mustRead(t, path)))
	sc.Buffer(make([]byte, 1<<20), 1<<26)
	for sc.Scan() {
		var r T
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, r)
	}
	return rows
}

// canon is the typed canonical form shared with tools/reference.py: N null, T/F bool, I int, D float
// bits, S hex UTF-8, [..] list, {hexkey:..} map sorted by UTF-8 bytes.
func canon(v any) string {
	switch t := v.(type) {
	case nil:
		return "N"
	case bool:
		if t {
			return "T"
		}
		return "F"
	case int64:
		return "I" + strconv.FormatInt(t, 10)
	case float64:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], math.Float64bits(t))
		return "D" + hex.EncodeToString(b[:])
	case string:
		return "S" + hex.EncodeToString([]byte(t))
	case []any:
		parts := make([]string, len(t))
		for i, x := range t {
			parts[i] = canon(x)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = hex.EncodeToString([]byte(k)) + ":" + canon(t[k])
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	return fmt.Sprintf("?%T", v)
}

// fixtureValue converts a decoded fixture value to the instance model (json.Number -> int64/float64).
func fixtureValue(v any) any {
	switch t := v.(type) {
	case json.Number:
		if !strings.ContainsAny(string(t), ".eE") {
			if n, err := t.Int64(); err == nil {
				return n
			}
		}
		f, _ := t.Float64()
		return f
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = fixtureValue(x)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, x := range t {
			out[k] = fixtureValue(x)
		}
		return out
	}
	return v
}

func lookupPointer(v any, pointer string) (any, bool) {
	for _, tok := range strings.Split(pointer, "/")[1:] {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		switch t := v.(type) {
		case map[string]any:
			x, ok := t[tok]
			if !ok {
				return nil, false
			}
			v = x
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(t) {
				return nil, false
			}
			v = t[i]
		default:
			return nil, false
		}
	}
	return v, true
}

type result struct{ Parse, Schema, Canon string }

// evaluate runs the package the way the S7 runner runs the reference: parse, then schema.
func evaluate(cat *Catalog, data []byte, form Form, family string) (result, map[string]any) {
	instance, _, err := LoadArtifact(data, form)
	if err != nil {
		var r *Reject
		if errors.As(err, &r) {
			return result{Parse: r.Code, Schema: "skip"}, nil
		}
		return result{Parse: "GO-ERROR:" + err.Error(), Schema: "skip"}, nil
	}
	out, err := cat.Validate(instance, family)
	if err != nil {
		return result{Parse: "ok", Schema: "GO-ERROR:" + err.Error()}, instance
	}
	return result{Parse: "ok", Schema: out.Result, Canon: canon(instance)}, instance
}

func formOf(s string) Form {
	if s == "markdown" {
		return FormMarkdown
	}
	return FormYAML
}

func loadTestCatalog(t *testing.T) *Catalog {
	t.Helper()
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

func writeSummary(t *testing.T, name string, v any) {
	t.Helper()
	t.Logf("%s: %+v", name, v)
	dir := os.Getenv("AIP_B03_OUT")
	if dir == "" {
		return
	}
	b, _ := json.MarshalIndent(v, "", " ")
	if err := os.WriteFile(filepath.Join(dir, name+".json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCatalogCopyMatchesS6(t *testing.T) {
	entries, err := catalogFS.ReadDir("catalog/schemas")
	if err != nil {
		t.Fatal(err)
	}
	files := []string{"catalog.json"}
	for _, e := range entries {
		files = append(files, "schemas/"+e.Name())
	}
	original, _ := os.ReadDir(filepath.Join(s6Dir, "schemas"))
	if len(original) != len(entries) {
		t.Fatalf("schema count: embedded %d, S6 %d", len(entries), len(original))
	}
	for _, f := range files {
		embedded, err := catalogFS.ReadFile("catalog/" + f)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(embedded, mustRead(t, filepath.Join(s6Dir, filepath.FromSlash(f)))) {
			t.Errorf("%s differs from the accepted S6 bundle", f)
		}
	}
}

func TestS7Fixtures(t *testing.T) {
	cat := loadTestCatalog(t)
	type ref struct{ ID, Parse, Schema, Canon string }
	refs := map[string]ref{}
	for _, r := range readJSONL[ref](t, s7Reference) {
		refs[r.ID] = r
	}
	fx := readFixture(t, s7Cases)
	var vsExpect, vsPython, instanceDiff, checkMiss []string
	total, bindingNotRun := 0, 0
	for _, c := range fx["cases"].([]any) {
		m := c.(map[string]any)
		id := m["id"].(string)
		data, err := base64.StdEncoding.DecodeString(m["input"].(string))
		if err != nil {
			t.Fatal(err)
		}
		total++
		got, instance := evaluate(cat, data, formOf(m["form"].(string)), m["family"].(string))
		expect := m["expect"].(map[string]any)
		if expect["binding"] != "skip" {
			bindingNotRun++ // D1/D1a binding is out of scope (K4)
		}
		if got.Parse != expect["parse"] || got.Schema != expect["schema"] {
			vsExpect = append(vsExpect, fmt.Sprintf("%s: got %s/%s want %s/%s", id, got.Parse, got.Schema, expect["parse"], expect["schema"]))
		}
		r, ok := refs[id]
		if !ok || got.Parse != r.Parse || got.Schema != r.Schema {
			vsPython = append(vsPython, fmt.Sprintf("%s: got %s/%s python %s/%s", id, got.Parse, got.Schema, r.Parse, r.Schema))
		} else if got.Canon != r.Canon {
			instanceDiff = append(instanceDiff, id)
		}
		checks, _ := m["checks"].([]any)
		for _, ch := range checks {
			pair := ch.([]any)
			v, found := lookupPointer(instance, pair[0].(string))
			if !found || canon(v) != canon(fixtureValue(pair[1])) {
				checkMiss = append(checkMiss, id+" "+pair[0].(string))
			}
		}
	}
	writeSummary(t, "s7", map[string]any{"cases": total, "mismatchVsExpectation": vsExpect, "mismatchVsPython": vsPython,
		"instanceDiffVsPython": instanceDiff, "checkMisses": checkMiss, "bindingExpectationsNotRun": bindingNotRun})
	if len(vsExpect)+len(vsPython)+len(instanceDiff)+len(checkMiss) > 0 {
		t.Errorf("S7: %d expectation, %d Python, %d instance, %d check mismatches", len(vsExpect), len(vsPython), len(instanceDiff), len(checkMiss))
	}
}

type pyValidity struct {
	ID          string
	ActualValid *bool
	Keywords    []string
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func sorted(xs []string) []string {
	out := append([]string(nil), xs...)
	sort.Strings(out)
	return out
}

func TestS6Fixtures(t *testing.T) {
	cat := loadTestCatalog(t)
	py := map[string]pyValidity{}
	for _, r := range readJSONL[pyValidity](t, filepath.Join(run6, "regression-s6", "results.jsonl")) {
		py[r.ID] = r
	}
	fx := readFixture(t, filepath.Join(s6Dir, "fixtures", "structural.json"))
	var validityDiff, expectMiss, dispatchMiss []string
	keywordSetDiff, total := 0, 0
	for _, c := range fx["cases"].([]any) {
		m := c.(map[string]any)
		id := m["id"].(string)
		out, err := cat.validateFamily(m["input"], m["family"].(string))
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		total++
		valid := out.Result == "ok"
		if p, ok := py[id]; !ok || p.ActualValid == nil || *p.ActualValid != valid {
			validityDiff = append(validityDiff, id)
		} else if strings.Join(out.Keywords, ",") != strings.Join(sorted(p.Keywords), ",") {
			keywordSetDiff++
		}
		if valid != m["expectedValid"].(bool) {
			expectMiss = append(expectMiss, id)
		} else if ek, ok := m["expectedKeyword"].(string); ok && !contains(out.Keywords, ek) {
			expectMiss = append(expectMiss, id+" (keyword "+ek+")")
		}
	}
	for _, d := range fx["dispatch"].([]any) {
		m := d.(map[string]any)
		got := "unsupported"
		if token, ok := m["schemaVersion"].(string); ok && cat.families[token] != "" {
			got = cat.families[token]
		}
		want, _ := m["expected"].(string)
		if got != want {
			dispatchMiss = append(dispatchMiss, m["id"].(string))
		}
	}
	writeSummary(t, "s6", map[string]any{"cases": total, "validityDiffVsPython": validityDiff, "expectationMisses": expectMiss,
		"keywordSetDiffersFromPython": keywordSetDiff, "dispatchMisses": dispatchMiss})
	if len(validityDiff)+len(expectMiss)+len(dispatchMiss) > 0 {
		t.Errorf("S6: %d validity, %d expectation, %d dispatch mismatches", len(validityDiff), len(expectMiss), len(dispatchMiss))
	}
}

func TestS10Lexical(t *testing.T) {
	cat := loadTestCatalog(t)
	py := map[string]pyValidity{}
	for _, r := range readJSONL[pyValidity](t, filepath.Join(run6, "regression-s10", "results.jsonl")) {
		py[r.ID] = r
	}
	fx := readFixture(t, s10Cases)
	var validityDiff, expectMiss []string
	total := 0
	for _, c := range fx["cases"].([]any) {
		m := c.(map[string]any)
		id := m["id"].(string)
		out, err := cat.validateFamily(m["instance"], m["family"].(string))
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		total++
		valid := out.Result == "ok"
		if p, ok := py[id]; !ok || p.ActualValid == nil || *p.ActualValid != valid {
			validityDiff = append(validityDiff, id)
		}
		ok := valid == m["expectedValid"].(bool)
		for _, k := range m["mustInclude"].([]any) {
			ok = ok && contains(out.Keywords, k.(string))
		}
		for _, k := range m["mustExclude"].([]any) {
			ok = ok && !contains(out.Keywords, k.(string))
		}
		if !ok {
			expectMiss = append(expectMiss, id)
		}
	}
	writeSummary(t, "s10", map[string]any{"cases": total, "validityDiffVsPython": validityDiff, "expectationMisses": expectMiss})
	if len(validityDiff)+len(expectMiss) > 0 {
		t.Errorf("S10: %d validity, %d expectation mismatches", len(validityDiff), len(expectMiss))
	}
}
