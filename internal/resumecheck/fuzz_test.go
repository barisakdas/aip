package resumecheck

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// FuzzCheck drives the complete resume check pipeline with arbitrary bytes. Check must never panic, must
// return exit 0, 4 or 1 with a non-nil code list that is empty exactly when the exit is 0, and must never
// return exit 0 for input that is not valid JSON.
func FuzzCheck(f *testing.F) {
	b, err := os.ReadFile("testdata/ic10-cases.json")
	if err != nil {
		f.Fatal(err)
	}
	var cases struct {
		Semantic []struct {
			Input json.RawMessage `json:"input"`
		} `json:"semantic"`
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		f.Fatal(err)
	}
	for _, c := range cases.Semantic {
		f.Add([]byte(c.Input))
	}
	for _, s := range []string{"", "null", "[]", "{}", "{} {}", `{"current":{},"current":{}}`, `{"x":"\ud800"}`,
		`{"x":NaN}`, "\xff", strings.Repeat("[", MaxDepth+2) + strings.Repeat("]", MaxDepth+2)} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		codes, exit := Check(bytes.NewReader(data))
		switch exit {
		case ExitConsistent, ExitRejected, ExitError:
		default:
			t.Fatalf("exit %d is not 0, 4 or 1 (codes %v)", exit, codes)
		}
		if codes == nil || (len(codes) == 0) != (exit == ExitConsistent) {
			t.Fatalf("misleading result: exit %d, codes %v", exit, codes)
		}
		if exit == ExitConsistent && !json.Valid(data) {
			t.Fatalf("exit 0 for input that is not valid JSON: %q", data)
		}
	})
}
