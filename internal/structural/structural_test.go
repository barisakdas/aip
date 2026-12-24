package structural

import (
	"errors"
	"strings"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf8"
)

func parseCode(t *testing.T, text string) string {
	t.Helper()
	_, err := ParseYAML(text, true)
	if err == nil {
		return "ok"
	}
	var r *Reject
	if !errors.As(err, &r) {
		t.Fatalf("%q: non-Reject error %v", text, err)
	}
	return r.Code
}

func TestStageOneAndFrontMatter(t *testing.T) {
	for _, c := range []struct {
		data, code string
	}{
		{strings.Repeat("a", MaxFile+1), "D3-SIZE"},
		{"\xEF\xBB\xBFa: b\n", "D3-BOM"},
		{"a: \xC3\n", "D3-UTF8"},
		{"a: \xED\xA0\x80\n", "D3-UTF8"}, // encoded surrogate
		{"a: b\rc\n", "D3-LONE-CR"},
		{"a: b\x01\n", "D3-CONTROL"},
		{"a: b\u0085\n", "D3-CONTROL"},
		{"a: b\u2028\n", "D3-LINESEP"},
	} {
		_, err := Decode([]byte(c.data))
		var r *Reject
		if !errors.As(err, &r) || r.Code != c.code {
			t.Errorf("Decode(%q) = %v, want %s", c.data, err, c.code)
		}
	}
	if _, _, err := SplitFrontMatter("a: b\n---\n"); err == nil || err.(*Reject).Code != "D3-FM-OPEN" {
		t.Errorf("missing opening fence: %v", err)
	}
	if _, _, err := SplitFrontMatter("---\na: b\n"); err == nil || err.(*Reject).Code != "D3-FM-CLOSE" {
		t.Errorf("missing closing fence: %v", err)
	}
	if y, body, err := SplitFrontMatter("---\r\na: b\r\n---\r\nbody\n"); err != nil || y != "a: b\r\n" || body != "body\n" {
		t.Errorf("CRLF front matter: %q %q %v", y, body, err)
	}
}

// TestD3cTabs covers the AIP v1 TAB rule and the reference-parser behaviours the package mirrors.
func TestD3cTabs(t *testing.T) {
	for _, c := range []struct{ text, code string }{
		{"s: \"a\tb\"\n", "ok"},
		{"s: 'a\tb'\n", "ok"},
		{"\"k\tk\": v\n", "ok"},
		{"s: |\n  a\tb\n", "ok"},
		{"s: |\n  \ta\n", "ok"}, // the go-yaml patch case
		{"s: >\n  \ta\n  b\n", "ok"},
		{"s: \"a\n\tb\"\n", "ok"},
		{"s: a\tb\n", "D3-SYNTAX"},       // plain scalar
		{"s:\tb\n", "D3-SYNTAX"},         // separation
		{"s: b\t# c\n", "D3-SYNTAX"},     // before a comment
		{"s: b # c\td\n", "D3-SYNTAX"},   // inside a comment
		{"# c\td\ns: b\n", "D3-SYNTAX"},  // full-line comment
		{"s: b\t\n", "D3-SYNTAX"},        // trailing
		{"s: [a,\tb]\n", "D3-SYNTAX"},    // flow separation
		{"s: |\t\n  a\n", "D3-SYNTAX"},   // after a block indicator
		{"s: b\n\t\n", "D3-SYNTAX"},      // TAB-only line
		{"s: |\n  a\n\t\n", "D3-SYNTAX"}, // TAB-only line after block content
		{"s: |\n\ta\n", "D3-SYNTAX"},     // indentation
		{"s:\n\t- a\n", "D3-SYNTAX"},
	} {
		if got := parseCode(t, c.text); got != c.code {
			t.Errorf("%q: got %s, want %s", c.text, got, c.code)
		}
	}
}

// TestReferenceParserCompatibility covers inputs where the package follows the pinned reference
// parser rather than plain go-yaml behaviour (several found by the run-1 differential corpus).
func TestReferenceParserCompatibility(t *testing.T) {
	for _, c := range []struct{ text, code string }{
		{"s: |\n \n  a\n", "D3-SYNTAX"},  // first leading empty line has spaces, a later one is wider
		{"s: |\n \n  \t\n", "D3-SYNTAX"}, // same, with a TAB as content
		{"s: |\n\n  a\n", "ok"},          // an empty first line is fine
		{"s: [\"a\":b]\n", "D3-SYNTAX"},  // quoted key, ':' without a following space, in a flow sequence
		{"s: [\"a\":]\n", "D3-SYNTAX"},
		{"s: ['a' :b]\n", "D3-SYNTAX"},
		{"s: [\"a\": b]\n", "ok"},
		{"s: {\"a\":b}\n", "ok"}, // allowed in a flow mapping
		{"%YAML 1.2\n---\ns: b\n", "D3-DIRECTIVE"},
		{"%YAML 2.0\n---\ns: b\n", "D3-SYNTAX"},
		{"%FOO bar\n---\ns: b\n", "D3-DOCSTART"},
		{"---\ns: b\n", "ok"},
		{"# c\n---\ns: b\n", "D3-DOCSTART"},
		{"s: b\n...\n", "D3-DOCEND"},
		{"s: b\n---\nt: c\n", "D3-MULTIDOC"},
		{"s: *a\n", "D3-ALIAS"},
		{"s: ! b\n", "D3-TAG"},
		{"s: \"\\ud800\"\n", "D3-SURROGATE"},
		{"", "D3-ROOT"},
		{"- a\n", "D3-ROOT"},
	} {
		if got := parseCode(t, c.text); got != c.code {
			t.Errorf("%q: got %s, want %s", c.text, got, c.code)
		}
	}
	if _, err := ParseYAML("---\ns: b\n", false); err == nil || err.(*Reject).Code != "D3-DOCSTART" {
		t.Errorf("front-matter document start: %v", err)
	}
}

// TestDoubleQuotedApostropheEscape: "\'" is not a YAML 1.2 escape; go-yaml decodes it, the reference
// rejects it (B03-S1 review R1). Keys and values, block and flow, multi-line and front matter.
func TestDoubleQuotedApostropheEscape(t *testing.T) {
	for _, c := range []struct{ text, code string }{
		{`s: "\'"` + "\n", "D3-SYNTAX"},
		{`s: "it\'s"` + "\n", "D3-SYNTAX"},
		{`"s\'": v` + "\n", "D3-SYNTAX"},
		{"s:\n  - \"\\'\"\n", "D3-SYNTAX"},
		{"s:\n  \"\\'\": v\n", "D3-SYNTAX"},
		{`s: ["\'"]` + "\n", "D3-SYNTAX"},
		{`s: {a: "x\'y"}` + "\n", "D3-SYNTAX"},
		{`s: {"\'": b}` + "\n", "D3-SYNTAX"},
		{`s: ["\'": b]` + "\n", "D3-SYNTAX"},
		{"s: \"a\n  \\'\"\n", "D3-SYNTAX"},
		{`s: "\\\'"` + "\n", "D3-SYNTAX"},
		{`s: "\\'"` + "\n", "ok"}, // an escaped backslash, then a plain apostrophe
		{`s: "'"` + "\n", "ok"},
		{`s: "\""` + "\n", "ok"},
		{`s: '\'` + "\n", "ok"}, // no escapes in single-quoted scalars
		{"s: |\n  \\'\n", "ok"},
		{`s: a\'b` + "\n", "ok"},
	} {
		if got := parseCode(t, c.text); got != c.code {
			t.Errorf("%q: got %s, want %s", c.text, got, c.code)
		}
	}
	_, _, err := LoadArtifact([]byte("---\nschemaVersion: aip-story-1\ntitle: \"it\\'s\"\n---\n## Goal\n"), FormMarkdown)
	if r, ok := err.(*Reject); !ok || r.Code != "D3-SYNTAX" {
		t.Errorf("front matter: %v", err)
	}
}

// TestSourceOffset: the table-based lookup equals a walk from the line start for every position,
// including columns past the line end, CRLF, multi-byte runes and a last line without LF.
func TestSourceOffset(t *testing.T) {
	walk := func(text string, starts []int, line, column int) int {
		if line < 1 || line > len(starts) || column < 1 {
			return -1
		}
		i := starts[line-1]
		for c := 1; c < column; c++ {
			if i >= len(text) || text[i] == '\n' {
				return -1
			}
			_, size := utf8.DecodeRuneInString(text[i:])
			i += size
		}
		return i
	}
	for _, text := range []string{"", "a", "a\n", "ab: c\n\nd\r\n", "\u00e9a: \U0001F600\nb\n\u3000x", "k: [\"\u00e9\", a]\n  x"} {
		s := newSource(text)
		for line := 0; line <= len(s.starts)+1; line++ {
			for column := 0; column <= len(text)+3; column++ {
				for range 2 { // the second lookup reads the cached table
					if got, want := s.offset(line, column), walk(text, s.starts, line, column); got != want {
						t.Fatalf("%q line %d column %d: got %d, want %d", text, line, column, got, want)
					}
				}
			}
		}
	}
}

func testCatalog(schema string) fstest.MapFS {
	return fstest.MapFS{
		"catalog.json": {Data: []byte(`{"artifacts":[{"artifact":"t","schemaVersion":"t-1","schema":"urn:aip:schema:t:1"}],
			"resources":{"urn:aip:schema:t:1":"t.json","urn:aip:schema:c:1":"c.json"}}`)},
		"t.json": {Data: []byte(schema)},
		"c.json": {Data: []byte(`{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"urn:aip:schema:c:1","$defs":{"s":{"type":"string"}}}`)},
	}
}

const schemaHead = `{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"urn:aip:schema:t:1",`

// TestRefMetaCheck: relative, remote, file and unknown references fail the whole catalog before
// compiling; fragments and catalog URNs pass. Nothing is ever loaded.
func TestRefMetaCheck(t *testing.T) {
	for ref, ok := range map[string]bool{
		"#/$defs/x":                                    true,
		"urn:aip:schema:c:1#/$defs/s":                  true,
		"urn:aip:schema:c:1":                           true,
		"other.schema.json":                            false,
		"./c.json":                                     false,
		"https://example.invalid/s.json":               false,
		"http://example.invalid/s.json":                false,
		"file:///C:/Windows/win.ini":                   false,
		"urn:aip:schema:unknown:1":                     false,
		"urn:aip:other:c:1":                            false,
		"https://json-schema.org/draft/2020-12/schema": false,
	} {
		schema := schemaHead + `"$defs":{"x":{"type":"string"}},"properties":{"p":{"$ref":"` + ref + `"}}}`
		_, err := loadCatalog(testCatalog(schema), time.Second)
		if (err == nil) != ok {
			t.Errorf("$ref %q: err=%v, want ok=%v", ref, err, ok)
		}
	}
	for _, schema := range []string{
		schemaHead + `"properties":{"p":{"$dynamicRef":"other.json"}}}`,
		schemaHead + `"properties":{"p":{"$ref":1}}}`,
		`{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"urn:aip:schema:other:1"}`,
		`{"$schema":"https://json-schema.org/draft/2019-09/schema","$id":"urn:aip:schema:t:1"}`,
	} {
		if _, err := loadCatalog(testCatalog(schema), time.Second); err == nil {
			t.Errorf("accepted %s", schema)
		}
	}
}

// TestRegexTimeoutFailsClosed: a pattern match that runs out of time never yields a result, also
// where a non-match would make the instance valid (inside "not").
func TestRegexTimeoutFailsClosed(t *testing.T) {
	evil := strings.Repeat("a", 64) + "!"
	for _, rule := range []string{`"pattern":"^(a+)+$"`, `"not":{"pattern":"^(a+)+$"}`} {
		cat, err := loadCatalog(testCatalog(schemaHead+`"properties":{"p":{"type":"string",`+rule+`}}}`), time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		out, err := cat.Validate(map[string]any{"schemaVersion": "t-1", "p": evil}, "t")
		if !errors.Is(err, ErrRegexTimeout) {
			t.Errorf("%s: got %+v, %v; want ErrRegexTimeout", rule, out, err)
		}
	}
}

func TestEmbeddedCatalogLoads(t *testing.T) {
	cat := loadTestCatalog(t)
	if len(cat.schemas) != 4 || len(cat.families) != 4 {
		t.Fatalf("families: %v", cat.families)
	}
	out, err := cat.Validate(map[string]any{"schemaVersion": "aip-core-1"}, "project-config")
	if err != nil || out.Result != "unsupported" {
		t.Errorf("unknown token: %+v %v", out, err)
	}
	out, err = cat.Validate(map[string]any{"schemaVersion": "aip-story-1"}, "project-config")
	if err != nil || out.Result != "family-mismatch" {
		t.Errorf("wrong family: %+v %v", out, err)
	}
}
