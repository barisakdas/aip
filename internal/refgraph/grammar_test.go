package refgraph

// Grammar tables (Windows and Unix path shapes, D4a device names, D6 URLs, D4.1/FE IDs) and the
// differential check that the core's grammar agrees exactly with the embedded Accepted S6 catalog.
// Device names, backslashes and colons stay in string tables: they cannot be committed as files on a
// Windows checkout.

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/structural"
)

var pathCases = []struct {
	path, code string
}{
	// valid
	{"docs/rfcs/AIP_RFC_v1.0.md", ""},
	{".ai/standards/risk-policy.md", ""},
	{"a", ""},
	{"COM0.md", ""},        // D4a.3
	{"LPT0", ""},           // D4a.3
	{"COM10.md", ""},       // D4a.3
	{"lpt10/x", ""},        // D4a.3
	{"CONSOLE.md", ""},     // D4a.3: only starts with a device name
	{"NULL", ""},           // D4a.3
	{"AUXILIARY.md", ""},   // D4a.3
	{".gitignore", ""},     // not a VCS directory name
	{"x/.github/y.md", ""}, // not a VCS directory name
	{"a.b.c/_-.x", ""},     // dots inside
	{"..a", ""},            // leading dots in a longer name are not traversal
	{strings.Repeat("a", 64) + "/b", ""},
	{strings.Repeat("a/", 119) + "bb", ""}, // exactly 240
	// absolute, drive and UNC (D4.2)
	{"/etc/passwd", CodePathAbsolute},
	{"//server/share/x", CodePathAbsolute},
	{`\\server\share\x`, CodePathAbsolute},
	{`\x`, CodePathAbsolute},
	{"C:/Windows/x", CodePathAbsolute},
	{"c:x", CodePathAbsolute},
	{"C:", CodePathAbsolute},
	// backslash
	{`docs\x.md`, CodePathBackslash},
	{`a/..\b`, CodePathBackslash},
	// traversal and empty segments
	{"../x", CodePathTraversal},
	{"a/../b", CodePathTraversal},
	{"a/./b", CodePathTraversal},
	{".", CodePathTraversal},
	{"..", CodePathTraversal},
	{"", CodePathInvalid},
	{"a//b", CodePathInvalid},
	{"a/", CodePathInvalid},
	// characters: percent encoding, ":" streams, spaces, non-ASCII, fragments
	{"a%2e%2e/b", CodePathInvalid},
	{"file.md:stream", CodePathInvalid},
	{"a b.md", CodePathInvalid},
	{"caf\u00e9.md", CodePathInvalid},
	{"x.md#frag", CodePathInvalid},
	{"CONIN$", CodePathInvalid},    // D4a.4
	{"COM\u00b9", CodePathInvalid}, // D4a.4
	// trailing dot and length
	{"x.", CodePathInvalid},
	{"dir./x", CodePathInvalid},
	{strings.Repeat("a", 65), CodePathInvalid},
	{strings.Repeat("a/", 120) + "b", CodePathInvalid}, // 241
	// VCS metadata (D4.3)
	{".git/config", CodePathVCS},
	{"sub/.GIT", CodePathVCS},
	{".hg/x", CodePathVCS},
	{"a/.Svn/b", CodePathVCS},
	// device basenames (D4a.1, D4a.2)
	{"CON", CodePathDeviceName},
	{"con.md", CodePathDeviceName},
	{"docs/NUL.tar.gz", CodePathDeviceName},
	{"aux/x", CodePathDeviceName},
	{"Prn.txt", CodePathDeviceName},
	{"com1", CodePathDeviceName},
	{"LPT9.log", CodePathDeviceName},
	{"a/Com5/b.md", CodePathDeviceName},
}

func TestPathCode(t *testing.T) {
	for _, c := range pathCases {
		if got := pathCode(c.path); got != c.code {
			t.Errorf("pathCode(%q) = %q, want %q", c.path, got, c.code)
		}
	}
}

var urlCases = []struct {
	url   string
	valid bool
}{
	{"https://github.com/org/repo/issues/12", true}, // D6.1 example
	{"https://github.com", true},
	{"https://xn--bcher-kva.example/x", true}, // IDN as punycode
	{"https://a.b-c.d/!\"$%&'()*+,-./:;<=>@[]^_`{|}~", true},
	{"https://h/", true},
	{"http://github.com/org/repo/issues/12", false},       // D6.1 examples of refusals
	{"https://user:pw@host/x", false},                     // userinfo
	{"https://user@host/x", false},                        // userinfo
	{"https://host:8443/x", false},                        // port
	{"https://host/x?a=1", false},                         // query
	{"https://host/x#c", false},                           // fragment
	{"HTTPS://host/x", false},                             // never normalized
	{"https://", false},                                   // empty host
	{"https:///x", false},                                 // empty host
	{"https://-a.com/x", false},                           // label edge hyphen
	{"https://a-.com/x", false},                           // label edge hyphen
	{"https://a..com/x", false},                           // empty label
	{"https://a.com./x", false},                           // trailing dot
	{"https://b\u00fccher.example/x", false},              // non-ASCII host
	{"https://h/a b", false},                              // space
	{"https://h/\u00e9", false},                           // non-ASCII path
	{"https://h/x\ty", false},                             // control
	{"https://h/" + strings.Repeat("a", maxURL-10), true}, // 2,048
	{"https://h/" + strings.Repeat("a", maxURL-9), false}, // 2,049
}

func TestIssueURL(t *testing.T) {
	for _, c := range urlCases {
		if got := issueURL(c.url); got != c.valid {
			t.Errorf("issueURL(%q) = %v, want %v", c.url, got, c.valid)
		}
	}
}

var storyIDCases = []struct {
	id    string
	valid bool
}{
	{"AIP-005", true}, {"A-000", true}, {"X1Y2-1234567", true}, {"A-" + strings.Repeat("1", 62), true},
	{"A-" + strings.Repeat("1", 63), false}, {"AIP-05", false}, {"aip-005", false}, {"1AIP-005", false},
	{"AIP_005", false}, {"AIP-005a", false}, {"A-B-001", false}, {"-001", false}, {"", false}, {"AIP-", false},
}

var checkIDCases = []struct {
	id    string
	valid bool
}{
	{"story-acceptance", true}, {"a", true}, {"a1-b2-c3", true}, {strings.Repeat("a", 64), true},
	{strings.Repeat("a", 65), false}, {"A", false}, {"1a", false}, {"a-", false}, {"a--b", false},
	{"-a", false}, {"a_b", false}, {"", false}, {"a.b", false},
}

func TestIDGrammar(t *testing.T) {
	for _, c := range storyIDCases {
		if storyID(c.id) != c.valid {
			t.Errorf("storyID(%q) != %v", c.id, c.valid)
		}
	}
	for _, c := range checkIDCases {
		if checkID(c.id) != c.valid {
			t.Errorf("checkID(%q) != %v", c.id, c.valid)
		}
	}
}

// randomPath draws from an alphabet weighted toward the characters the grammar cares about.
func randomPath(r *rand.Rand) string {
	pieces := []string{"a", "Z", "0", ".", "_", "-", "/", "\\", ":", "%", " ", "#", "?", "..", ".git", ".HG", "con", "COM1",
		"lpt0", "nul.md", "x.md", "\u00e9", "C:", "//", "aux.", strings.Repeat("b", 63)}
	var b strings.Builder
	for n := r.Intn(8); n >= 0; n-- {
		b.WriteString(pieces[r.Intn(len(pieces))])
	}
	return b.String()
}

func randomURL(r *rand.Rand) string {
	pieces := []string{"https://", "http://", "a", "-", ".", "/", ":", "@", "?", "#", "8443", "x", "\u00fc", " ", "%20", "~", "\"", "\t"}
	var b strings.Builder
	if r.Intn(3) > 0 {
		b.WriteString("https://")
	}
	for n := r.Intn(8); n >= 0; n-- {
		b.WriteString(pieces[r.Intn(len(pieces))])
	}
	return b.String()
}

// TestGrammarAgreesWithCatalog checks that the core accepts exactly the paths, URLs and IDs the
// embedded Accepted S6 schemas accept, over the tables and random strings with a fixed seed.
func TestGrammarAgreesWithCatalog(t *testing.T) {
	cat, err := structural.LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	valid := func(instance map[string]any, family string) bool {
		out, err := cat.Validate(instance, family)
		if err != nil {
			t.Fatal(err)
		}
		return out.Result == "ok"
	}
	binding := func(ref map[string]any) map[string]any {
		return map[string]any{"schemaVersion": "aip-specification-reference-1", "binding": ref}
	}
	r := rand.New(rand.NewSource(5))
	paths := make([]string, 0, len(pathCases)+600)
	for _, c := range pathCases {
		paths = append(paths, c.path)
	}
	for i := 0; i < 600; i++ {
		paths = append(paths, randomPath(r))
	}
	for _, p := range paths {
		if core, schema := pathCode(p) == "", valid(binding(map[string]any{"kind": "local", "path": p}), FamilySpecificationReference); core != schema {
			t.Errorf("path %q: core %v, schema %v", p, core, schema)
		}
	}
	urls := make([]string, 0, len(urlCases)+600)
	for _, c := range urlCases {
		urls = append(urls, c.url)
	}
	for i := 0; i < 600; i++ {
		urls = append(urls, randomURL(r))
	}
	for _, u := range urls {
		if core, schema := issueURL(u), valid(binding(map[string]any{"kind": "issue", "url": u}), FamilySpecificationReference); core != schema {
			t.Errorf("url %q: core %v, schema %v", u, core, schema)
		}
	}
	for _, c := range storyIDCases {
		s := storyInstance(c.id, nil, local("docs/x.md"))
		if core, schema := storyID(c.id), valid(s, FamilyStory); core != schema {
			t.Errorf("story id %q: core %v, schema %v", c.id, core, schema)
		}
	}
	for _, c := range checkIDCases {
		if core, schema := checkID(c.id), valid(checkInstance(c.id, local("p.md")), FamilyRequiredCheck); core != schema {
			t.Errorf("check id %q: core %v, schema %v", c.id, core, schema)
		}
	}
	// FB F05/F09: the standards prefix agrees with the schema's standardsLocal.
	for _, p := range []string{".ai/standards/x.md", ".ai/standards/a/b.md", ".ai/Standards/x.md", "ai/standards/x.md", ".ai/standards", ".ai/standardsx/y"} {
		core := pathCode(p) == "" && strings.HasPrefix(p, standardsPrefix)
		cfg := configInstance([]any{local("c.yaml")}, local(p), nil)
		if schema := valid(cfg, FamilyProjectConfig); core != schema {
			t.Errorf("standards path %q: core %v, schema %v", p, core, schema)
		}
	}
}
