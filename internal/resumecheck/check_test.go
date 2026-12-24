package resumecheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

type fixture struct {
	ID       string         `json:"id"`
	Input    map[string]any `json:"input"`
	Expected []string       `json:"expected"`
}

func fixtures(t *testing.T) []fixture {
	t.Helper()
	b, err := os.ReadFile("testdata/ic10-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Semantic []fixture `json:"semantic"`
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&f); err != nil {
		t.Fatal(err)
	}
	return f.Semantic
}
func base(t *testing.T, id string) map[string]any {
	t.Helper()
	for _, f := range fixtures(t) {
		if f.ID == id {
			return f.Input
		}
	}
	t.Fatal(id)
	return nil
}
func runInput(t *testing.T, input map[string]any, want int, code string) {
	t.Helper()
	b, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	codes, got := Check(bytes.NewReader(b))
	if got != want {
		t.Fatalf("exit=%d want=%d codes=%v", got, want, codes)
	}
	// An empty, non-nil list is the only consistent result; any code rejects.
	if codes == nil || (len(codes) == 0) != (want == ExitConsistent) {
		t.Fatalf("misleading result: exit=%d codes=%v", got, codes)
	}
	if code != "" && !reflect.DeepEqual(codes, []string{code}) {
		t.Fatalf("codes=%v want=%s", codes, code)
	}
}

func TestCommandSchemaGateAllBindingPaths(t *testing.T) {
	for _, id := range []string{"sem-res-fresh", "sem-res-recovered-earlier-handoff", "sem-res-recovered-new-handoff"} {
		t.Run(id, func(t *testing.T) {
			runInput(t, base(t, id), ExitConsistent, "")
			for _, key := range []string{"activeScope", "resumeChecks"} {
				x := base(t, id)
				delete(object(x["handoff"]), key)
				runInput(t, x, ExitRejected, "RES-HANDOFF-SCHEMA-INVALID")
			}
			cl := object(object(base(t, id)["current"])["claim"])
			for key := range cl {
				if key == "recovery" && cl["status"] != "recovered" {
					continue
				}
				x := base(t, id)
				delete(object(object(x["current"])["claim"]), key)
				runInput(t, x, ExitRejected, "RES-CLAIM-SCHEMA-INVALID")
			}
			if id != "sem-res-fresh" {
				x := base(t, id)
				delete(object(object(object(x["current"])["claim"])["recovery"]), "approvalReference")
				runInput(t, x, ExitRejected, "RES-CLAIM-SCHEMA-INVALID")
			}
			for _, v := range []any{nil, false, 1, "bad", []any{}} {
				x := base(t, id)
				x["current"] = v
				runInput(t, x, ExitRejected, "RES-CONTEXT-INVALID")
				x = base(t, id)
				x["handoff"] = v
				runInput(t, x, ExitRejected, "RES-HANDOFF-SCHEMA-INVALID")
				x = base(t, id)
				object(x["current"])["claim"] = v
				runInput(t, x, ExitRejected, "RES-CLAIM-SCHEMA-INVALID")
			}
		})
	}
}

func TestReferenceFixtures(t *testing.T) {
	c, err := newChecker()
	if err != nil {
		t.Fatal(err)
	}
	compared, rejected := 0, 0
	for _, f := range fixtures(t) {
		t.Run(f.ID, func(t *testing.T) {
			got, err := c.check(f.Input)
			if err != nil {
				t.Fatal(err)
			}
			cur := object(f.Input["current"])
			h, _ := c.catalog.Validate(object(f.Input["handoff"]), "handoff")
			cl, _ := c.catalog.Validate(object(cur["claim"]), "claim")
			if h.Result != "ok" || cl.Result != "ok" || !validContext(cur) {
				if len(got) == 0 {
					t.Fatal("invalid artifacts/context accepted")
				}
				rejected++
				return
			}
			compared++
			if !reflect.DeepEqual(got, f.Expected) {
				t.Fatalf("got=%v expected=%v", got, f.Expected)
			}
		})
	}
	t.Logf("semantic comparisons=%d; rejected before semantics=%d", compared, rejected)
}

func TestCommandRefusesInvalidJSON(t *testing.T) {
	for _, s := range []string{"", "null", "[]", "{} {}", `{"current":{},"current":{}}`, `{"x":{"a":1,"\u0061":2}}`, `{"x":NaN}`, string([]byte{0xff}), strings.Repeat("[", MaxDepth+2) + strings.Repeat("]", MaxDepth+2), strings.Repeat(" ", MaxInputBytes+1)} {
		if codes, code := Check(strings.NewReader(s)); code != ExitRejected || !reflect.DeepEqual(codes, []string{"RES-INPUT-INVALID"}) {
			t.Fatalf("code=%d codes=%v", code, codes)
		}
	}
}

func TestSchemaBeforeSemanticTime(t *testing.T) {
	x := base(t, "sem-res-fresh")
	object(x["current"])["now"] = "not-a-time"
	delete(object(x["handoff"]), "activeScope")
	runInput(t, x, ExitRejected, "RES-HANDOFF-SCHEMA-INVALID")
}

func TestTimeBoundaries(t *testing.T) {
	for _, s := range []string{"0000-01-01T00:00:00Z", "2026-02-31T00:00:00Z", "2026-01-01T00:00:00.1234567890Z", "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00,1Z"} {
		x := base(t, "sem-res-fresh")
		object(x["current"])["now"] = s
		runInput(t, x, ExitRejected, "RES-TIME-INVALID")
	}
	x := base(t, "sem-res-fresh")
	object(x["handoff"])["createdAt"] = "2026-12-01T09:00:00.000000001Z"
	runInput(t, x, ExitRejected, "RES-CLAIM-STALE")
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errors.New("broken") }

// Output writing moved to internal/cli (ic02-cli-2); its write-failure tests live there.
// A read failure stays a transport rejection; a checker failure is RES-CHECK-ERROR, exit 1.
func TestCheckFailures(t *testing.T) {
	if codes, code := Check(brokenReader{}); code != ExitRejected || !reflect.DeepEqual(codes, []string{"RES-INPUT-INVALID"}) {
		t.Fatalf("read failure: code=%d codes=%v", code, codes)
	}
	b, _ := json.Marshal(base(t, "sem-res-fresh"))
	defer func(f func() (*checker, error)) { loadChecker = f }(loadChecker)
	loadChecker = func() (*checker, error) { return nil, errors.New("injected") }
	if codes, code := Check(bytes.NewReader(b)); code != ExitError || !reflect.DeepEqual(codes, []string{"RES-CHECK-ERROR"}) {
		t.Fatalf("checker failure: code=%d codes=%v", code, codes)
	}
}

func TestPinnedResources(t *testing.T) {
	b, err := os.ReadFile("testdata/w1.sha256")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		parts := strings.SplitN(line, "  ", 2)
		data, err := os.ReadFile(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprintf("%x", sha256.Sum256(data)) != parts[0] {
			t.Fatalf("pinned W1 resource changed: %s", parts[1])
		}
	}
}

func TestW1StructuralFixtures(t *testing.T) {
	c, err := newChecker()
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, path := range []string{"testdata/ic04-cases.json", "testdata/ic10-cases.json"} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var f struct {
			Cases []struct {
				ID, Family    string
				Input         map[string]any
				ExpectedValid bool
			}
		}
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		if err := d.Decode(&f); err != nil {
			t.Fatal(err)
		}
		for _, x := range f.Cases {
			if x.Family != "claim" && x.Family != "handoff" {
				continue
			}
			count++
			out, err := c.catalog.Validate(x.Input, x.Family)
			if err != nil || (out.Result == "ok") != x.ExpectedValid {
				t.Errorf("%s: %+v %v", x.ID, out, err)
			}
		}
	}
	t.Logf("structural fixtures=%d", count)
}

func TestUnicodeEscapes(t *testing.T) {
	for _, s := range []string{`{"x":"\ud800"}`, `{"x":"\udc00"}`, `{"x":"\ud800\u0061"}`} {
		if _, err := Decode(strings.NewReader(s)); err == nil {
			t.Fatalf("accepted %s", s)
		}
	}
	for _, s := range []string{`{"x":"\ud83d\ude00"}`, `{"x":"\\ud800"}`} {
		if _, err := Decode(strings.NewReader(s)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNumberLimits(t *testing.T) {
	for _, s := range []string{`{"x":1e999999999}`, `{"x":1e-999999999}`, `{"x":` + strings.Repeat("1", 65) + `}`} {
		if _, err := Decode(strings.NewReader(s)); err == nil {
			t.Fatal("unbounded number admitted")
		}
	}
}

// A float64 comparison cannot go wrong through check(): the handoff schema bounds
// policyRevision to 1..2147483647, float64 holds every integer up to 2^53 exactly, and
// validContext requires an int64 current value, so float equality there implies integer
// equality. The helper is therefore tested directly with 2^53 and 2^53+1, which are
// equal as float64 but differ as int64.
func TestSamePolicyRevisionExact(t *testing.T) {
	a, b := json.Number("9007199254740992"), json.Number("9007199254740993")
	af, _ := a.Float64()
	bf, _ := b.Float64()
	if af != bf {
		t.Fatal("precondition: 2^53 and 2^53+1 must be equal as float64")
	}
	for _, c := range []struct {
		h, c any
		want bool
	}{
		{a, b, false},
		{b, a, false},
		{a, a, true},
		{json.Number("2147483647"), json.Number("2147483647"), true},
		{json.Number("2147483647"), json.Number("2147483648"), false},
		{json.Number("1.0"), json.Number("1"), true},
		{json.Number("1e0"), json.Number("1"), true},
		{json.Number("10e-1"), json.Number("1"), true},
		{json.Number("1.5"), json.Number("1"), false},
		{json.Number("x"), json.Number("1"), false},
		{json.Number("1"), json.Number("9223372036854775808"), false},
		{json.Number("1"), nil, false},
		{nil, json.Number("1"), false},
		{1, 1, false},
	} {
		if got := samePolicyRevision(c.h, c.c); got != c.want {
			t.Errorf("samePolicyRevision(%v, %v)=%v want %v", c.h, c.c, got, c.want)
		}
	}
}

func TestPolicyRevisionThroughCheck(t *testing.T) {
	for _, c := range []struct {
		handoff, current json.Number
		code             string
	}{
		{"2147483647", "2147483647", ""},
		{"2147483647", "2147483648", "RES-POLICY-CHANGED"},
		{"2147483647", "9007199254740993", "RES-POLICY-CHANGED"},
		{"1", "9223372036854775807", "RES-POLICY-CHANGED"},
		// Schema-valid integer literals in another spelling keep their value:
		// behaviour is unchanged from the float comparison for these inputs.
		{"1.0", "1", ""},
		{"1e0", "1", ""},
		{"10e-1", "1", ""},
		{"2.0", "1", "RES-POLICY-CHANGED"},
	} {
		x := base(t, "sem-res-fresh")
		object(x["handoff"])["policyRevision"] = c.handoff
		object(x["current"])["policyRevision"] = c.current
		if c.code == "" {
			runInput(t, x, ExitConsistent, "")
		} else {
			runInput(t, x, ExitRejected, c.code)
		}
	}
}
