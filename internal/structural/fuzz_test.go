package structural

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

// checkInstance asserts the invariants every accepted instance must keep: D3 depth, scalar size and
// content, D3.5 integer range and A4 float placement. (Escaped LS/PS in values are an accepted S7
// residual and are not checked.)
func checkInstance(t *testing.T, v any, pointer string, depth int) {
	switch x := v.(type) {
	case map[string]any:
		if depth > MaxDepth {
			t.Fatalf("%s: depth %d", pointer, depth)
		}
		for k, c := range x {
			checkString(t, k, pointer)
			checkInstance(t, c, pointer+"/"+escapePointer(k), depth+1)
		}
	case []any:
		if depth > MaxDepth {
			t.Fatalf("%s: depth %d", pointer, depth)
		}
		for _, c := range x {
			checkInstance(t, c, pointer+"/i", depth+1)
		}
	case string:
		checkString(t, x, pointer)
	case int64:
		if x > MaxInt || x < -MaxInt {
			t.Fatalf("%s: integer out of range", pointer)
		}
	case float64:
		if !strings.HasPrefix(pointer, "/extensions/") || math.IsNaN(x) || math.IsInf(x, 0) {
			t.Fatalf("%s: float not allowed", pointer)
		}
	case nil, bool:
	default:
		t.Fatalf("%s: unexpected type %T", pointer, v)
	}
}

func checkString(t *testing.T, s, pointer string) {
	if len(s) > MaxScalar {
		t.Fatalf("%s: scalar of %d bytes", pointer, len(s))
	}
	for _, r := range s {
		if isControl(r) {
			t.Fatalf("%s: control character U+%04X", pointer, r)
		}
	}
}

// FuzzLoadArtifact checks that no input panics, every failure is a Reject, accepted instances keep
// the D3/A4 invariants and schema validation never fails without a classification.
func FuzzLoadArtifact(f *testing.F) {
	for _, seed := range []string{
		"schemaVersion: aip-project-config-1\nprotocolVersion: aip-core-1\nprofile: lite\nscope: |\n  \ta\n",
		"---\nschemaVersion: aip-story-1\nid: AIP-003\n---\n## Goal\n",
		"a: [b, {c: d}]\n", "k: \"x\\ty\"\n", "%YAML 1.2\n---\na: b\n", "a: &x 1\nb: *x\n", "a: |\n \n  b\n",
		"k: [\"a\":b]\n", "extensions:\n  ns.x:\n    v: 1.5\n",
	} {
		f.Add([]byte(seed), false)
		f.Add([]byte(seed), true)
	}
	cat, err := LoadCatalog()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte, markdown bool) {
		form := FormYAML
		if markdown {
			form = FormMarkdown
		}
		type result struct {
			instance map[string]any
			err      error
		}
		done := make(chan result, 1)
		go func() {
			instance, _, err := LoadArtifact(data, form)
			done <- result{instance, err}
		}()
		var instance map[string]any
		select {
		case r := <-done:
			instance, err = r.instance, r.err
		case <-time.After(2 * time.Second):
			t.Fatalf("LoadArtifact did not finish within 2 s on a %d-byte input", len(data))
		}
		if err != nil {
			var r *Reject
			if !errors.As(err, &r) {
				t.Fatalf("non-Reject error: %v", err)
			}
			return
		}
		if instance == nil {
			t.Fatal("accepted without an instance")
		}
		checkInstance(t, instance, "", 1)
		if _, err := cat.Validate(instance, "project-config"); err != nil && !errors.Is(err, ErrRegexTimeout) {
			t.Fatalf("validation error: %v", err)
		}
	})
}
