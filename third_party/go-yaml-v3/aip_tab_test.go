package yaml_test

// AIP B03-S1 TAB tests for the yaml/go-yaml#383 scanner patch (scratch evaluation, not product code).
// The same file runs against the unpatched and the patched copy; only the "fixed" group may differ.

import (
	"fmt"
	"testing"

	"go.yaml.in/yaml/v3"
)

type tabCase struct {
	name, in string
	path     []interface{} // map key (string) or sequence index (int); empty means the root value
	want     string
}

// fixed: valid YAML 1.2 the unpatched scanner rejects; the TAB is the first content character of
// the first non-empty line of an auto-detected block scalar.
var tabFixed = []tabCase{
	{"literal-leading-tab", "s: |\n  \ta\n", []interface{}{"s"}, "\ta\n"},
	{"folded-leading-tab", "s: >\n  \ta\n", []interface{}{"s"}, "\ta\n"},
	{"strip-two-lines", "s: |-\n  \ta\n  b\n", []interface{}{"s"}, "\ta\nb"},
	{"keep-trailing-break", "s: |+\n  \ta\n\n", []interface{}{"s"}, "\ta\n\n"},
	{"leading-empty-line", "s: |\n\n  \ta\n", []interface{}{"s"}, "\n\ta\n"},
	{"nested-mapping", "m:\n  s: |\n    \tx\n", []interface{}{"m", "s"}, "\tx\n"},
	{"sequence-item", "- |\n  \tx\n", []interface{}{0}, "\tx\n"},
	{"root-scalar", "|\n \tx\n", nil, "\tx\n"},
	{"one-space-indent-two-tabs", "s: |\n \t\ta\n", []interface{}{"s"}, "\t\ta\n"},
	{"folded-more-indented", "s: >\n  \ta\n  b\n  c\n", []interface{}{"s"}, "\ta\nb c\n"},
	{"following-key", "s: |\n  \ta\n  b\nt: x\n", []interface{}{"t"}, "x"},
	{"s7-fixture", "schemaVersion: aip-project-config-1\nprotocolVersion: aip-core-1\nprofile: lite\nscope: |\n  \ta\nrequiredChecks:\n  - kind: local\n    path: checks/story-acceptance.yaml\nriskPolicy:\n  kind: local\n  path: .ai/standards/risk-policy.md\n", []interface{}{"scope"}, "\ta\n"},
}

// accepted: TAB positions both copies must accept with this value.
var tabAccepted = []tabCase{
	{"explicit-indicator", "s: |2\n  \ta\n", []interface{}{"s"}, "\ta\n"},
	{"tab-on-later-line", "s: |\n  a\n  \tb\n", []interface{}{"s"}, "a\n\tb\n"},
	{"tab-inside-line", "s: |\n  a\tb\n", []interface{}{"s"}, "a\tb\n"},
	{"double-quoted", "s: \"a\tb\"\n", []interface{}{"s"}, "a\tb"},
	{"single-quoted", "s: 'a\tb'\n", []interface{}{"s"}, "a\tb"},
	{"quoted-key", "\"k\tk\": v\n", []interface{}{"k\tk"}, "v"},
}

// rejected: TAB used as indentation; both copies must fail.
var tabRejected = []tabCase{
	{"literal-tab-at-column-0", "s: |\n\ta\n", nil, ""},
	{"nested-tab-below-parent-indent", "m:\n  s: |\n  \tx\n", nil, ""},
	{"leading-empty-line-wider", "s: |\n    \n  \ta\n", nil, ""},
	{"tab-in-detected-indent", "s: |\n    a\n  \tb\n", nil, ""},
	{"tab-in-explicit-indent", "s: |2\n \ta\n", nil, ""},
	{"sequence-tab-at-column-0", "- |\n\tx\n", nil, ""},
	{"root-tab-at-column-0", "|\n\tx\n", nil, ""},
	{"mapping-tab-indent", "a:\n\tb: c\n", nil, ""},
	{"plain-continuation-tab", "a: b\n\tc\n", nil, ""},
}

func lookup(v interface{}, path []interface{}) (interface{}, error) {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]interface{})
			if !ok {
				return nil, fmt.Errorf("not a mapping at %q", k)
			}
			v = m[k]
		case int:
			s, ok := v.([]interface{})
			if !ok || k >= len(s) {
				return nil, fmt.Errorf("no item %d", k)
			}
			v = s[k]
		}
	}
	return v, nil
}

func checkValue(t *testing.T, c tabCase) {
	t.Helper()
	var v interface{}
	if err := yaml.Unmarshal([]byte(c.in), &v); err != nil {
		t.Errorf("%s: unexpected error: %v", c.name, err)
		return
	}
	got, err := lookup(v, c.path)
	if err != nil || got != c.want {
		t.Errorf("%s: got %#v (%v), want %#v", c.name, got, err, c.want)
	}
}

func TestAIPTabFixed(t *testing.T) {
	for _, c := range tabFixed {
		checkValue(t, c)
	}
}

func TestAIPTabAccepted(t *testing.T) {
	for _, c := range tabAccepted {
		checkValue(t, c)
	}
}

func TestAIPTabRejected(t *testing.T) {
	for _, c := range tabRejected {
		var v interface{}
		if err := yaml.Unmarshal([]byte(c.in), &v); err == nil {
			t.Errorf("%s: accepted, got %#v", c.name, v)
		} else {
			t.Logf("%s: %v", c.name, err)
		}
	}
}
