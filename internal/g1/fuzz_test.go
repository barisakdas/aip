package g1

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/barisakdas/aip/internal/g1/g1test"
	"github.com/barisakdas/aip/internal/govern"
)

// Fuzz and property tests of the strict loaders, the canonical change-record form, the event log as
// g1 builds and replays it, path confinement and Check over mutated request trees. Seeds that once
// mattered live in testdata/fuzz/<Target>/ and run as ordinary tests.

// modelDepth is the number of nested containers of a JSON-model value (a scalar is 0).
func modelDepth(v any) int {
	d := 0
	switch x := v.(type) {
	case map[string]any:
		for _, c := range x {
			d = max(d, modelDepth(c))
		}
		return d + 1
	case []any:
		for _, c := range x {
			d = max(d, modelDepth(c))
		}
		return d + 1
	}
	return 0
}

// checkModel asserts that v holds only the JSON-model types of decodeStrict, integers within ±(2^53-1)
// and valid UTF-8 strings and keys.
func checkModel(t *testing.T, v any) {
	t.Helper()
	switch x := v.(type) {
	case map[string]any:
		for k, c := range x {
			if !utf8.ValidString(k) {
				t.Fatalf("key %q is not UTF-8", k)
			}
			checkModel(t, c)
		}
	case []any:
		for _, c := range x {
			checkModel(t, c)
		}
	case string:
		if !utf8.ValidString(x) {
			t.Fatalf("string %q is not UTF-8", x)
		}
	case int64:
		if x > maxSafeInt || x < -maxSafeInt {
			t.Fatalf("integer %d out of range", x)
		}
	case bool, nil:
	default:
		t.Fatalf("unexpected type %T", v)
	}
}

// uEscape spells every rune of s as a \uXXXX escape (a surrogate pair above the BMP).
func uEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		for _, u := range utf16.Encode([]rune{r}) {
			b.WriteString(`\u` + strconv.FormatUint(uint64(u)|0x10000, 16)[1:])
		}
	}
	return b.String()
}

func codeOf(data []byte) string { _, c := decodeStrict(data); return c }

// FuzzDecodeStrict: no input panics; a refusal carries no value; invalid UTF-8 is always IN-JSON-UTF8;
// an accepted document is valid JSON, holds only the JSON model, is at most 16 containers deep and
// re-encodes to bytes that decode to the same model. Derived from every accepted document, a
// duplicate key (also spelled with escapes), a 17th container level, trailing data and an invalid
// UTF-8 byte are always refused with their own code.
func FuzzDecodeStrict(f *testing.F) {
	for _, s := range []string{`{"a":1}`, `{"a":-9007199254740991}`, `{"a":1,"\u0061":2}`, `[[[[]]]]`, `"x"`, `null`, `true`,
		`{"a":{"b":[1,true,null,"s"]},"é":"\u00e9 \ud83d\ude00"}`, "\xef\xbb\xbf{}", `{"\ud800":1}`, `{"\ud800":1,"\udc00":2}`,
		`1e3`, `-0`, `{"a":1} x`, strings.Repeat("[", 16) + strings.Repeat("]", 16), strings.Repeat("[", 17) + strings.Repeat("]", 17),
		`{"a":9007199254740992}`, `[1,2,]`, `{"a" 1}`, `[1 2]`, ` {"x":"\u2028"} `} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v, code := decodeStrict(data)
		if code != "" {
			if v != nil {
				t.Fatalf("refused (%s) with a value", code)
			}
			if !utf8.Valid(data) && code != CodeJSONUTF8 {
				t.Fatalf("invalid UTF-8 refused as %s", code)
			}
			return
		}
		if !utf8.Valid(data) || !json.Valid(data) {
			t.Fatalf("accepted bytes that are not valid UTF-8 JSON: %q", data)
		}
		checkModel(t, v)
		d := modelDepth(v)
		if d > maxDepth {
			t.Fatalf("accepted depth %d", d)
		}
		enc, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if v2, c := decodeStrict(enc); c != "" || !reflect.DeepEqual(v, v2) {
			t.Fatalf("re-encoded form %q: %s / %#v != %#v", enc, c, v2, v)
		}
		if c := codeOf(append(append([]byte{}, data...), " 0"...)); c != CodeJSONTrailing {
			t.Fatalf("trailing value: %s", c)
		}
		n := maxDepth + 1 - d
		if c := codeOf([]byte(strings.Repeat("[", n) + string(data) + strings.Repeat("]", n))); c != CodeJSONDepth {
			t.Fatalf("depth %d: %s", maxDepth+1, c)
		}
		bad := append(append(append([]byte{}, data[:len(data)/2]...), 0xFF), data[len(data)/2:]...)
		if c := codeOf(bad); c != CodeJSONUTF8 {
			t.Fatalf("0xFF byte: %s", c)
		}
		if m, ok := v.(map[string]any); ok && len(m) > 0 {
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			plain, _ := json.Marshal(keys[0])
			for _, spelled := range []string{string(plain), `"` + uEscape(keys[0]) + `"`} {
				dup := append([]byte("{"+spelled+":null,"), enc[1:]...)
				if c := codeOf(dup); c != CodeJSONDuplicate {
					t.Fatalf("duplicate key %s: %s", spelled, c)
				}
			}
		}
	})
}

// TestDocumentSizeLimit: the D3 size limit is the loader's (decodeStrict has none): a request of
// exactly MaxDocument bytes loads, one byte more is IN-FILE-TOO-LARGE.
func TestDocumentSizeLimit(t *testing.T) {
	tr := g1test.New(t)
	tr.Design()
	req := tr.Write()
	data, err := os.ReadFile(req)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{MaxDocument, MaxDocument + 1} {
		padded := append(append([]byte{}, data...), bytes.Repeat([]byte(" "), size-len(data))...)
		if err := os.WriteFile(req, padded, 0o644); err != nil {
			t.Fatal(err)
		}
		r := check(t, req)
		tooLarge := strings.Join(r.Codes, ",") == CodeFileTooLarge
		if tooLarge != (size > MaxDocument) {
			t.Fatalf("%d bytes: %v", size, r.Codes)
		}
	}
}

// handRecord is a valid hand-written YAML record: flow style, plain scalars, comments.
const handRecord = `# hand-written
schemaVersion: g1-change-1
changeId: chg-0001
title: 'Add order export'
requester: {kind: human, id: mehmet}
policy: {policyId: acme, revision: 1, sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
declaredRisk: medium
riskOverride: {tier: low, reason: "generated docs only"}
stages:
  - stage: design
    producer: {kind: agent, id: session-1, tool: claude-code}
    deliverable: {path: design.md, sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
    sources: [{sourceId: arch-std, version: "v1 @ 2026", sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}]
    escalate: true
    createdAt: "2026-12-09T10:00:00Z"
decisions:
  - {id: d1, kind: blocking-question, stage: design, text: "Which format? \"CSV\" or JSON — ünïcode", status: answered,
     resolvedBy: {kind: human, id: mehmet}, resolution: CSV}
events:
  - seq: 1
    type: claim
    stage: design
    actor: {kind: agent, id: session-1, tool: claude-code}
    at: "2026-12-09T09:30:00Z"
    prev: "0000000000000000000000000000000000000000000000000000000000000000"
`

// sizeOnly reports whether every finding is a size refusal of the canonical form.
func sizeOnly(fs []govern.Finding) bool {
	for _, f := range fs {
		if f.Code != CodeFileTooLarge && f.Code != CodeTooLargeForYAML {
			return false
		}
	}
	return true
}

// roundTrip asserts that c, the model of an accepted record, is written by both canonical forms (unless
// it is too large for one) and reads back as exactly c, and that writing the read-back again gives the
// same bytes (encodeRecord's own check, repeated here through a fresh load).
func roundTrip(t *testing.T, c *govern.Change, origin string) {
	t.Helper()
	want := dump(t, c)
	for _, name := range []string{"change.yaml", "change.json"} {
		data, back, fs, err := encodeRecord(c, name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(fs) > 0 {
			if sizeOnly(fs) {
				continue
			}
			t.Fatalf("a record accepted as %s is refused in canonical %s form: %v", origin, name, fs)
		}
		if got := dump(t, back); got != want {
			t.Fatalf("%s: the round trip changed the model:\n%s\n%s", name, got, want)
		}
		ld := &loader{}
		m, err := ld.decodeChange(name, data)
		if err != nil || m == nil {
			t.Fatalf("%s: canonical bytes do not reload: %v %v", name, ld.findings, err)
		}
		if again, err := MarshalChange(mapChange(m), strings.HasSuffix(name, ".json")); err != nil || !bytes.Equal(again, data) {
			t.Fatalf("%s: canonical form is not idempotent", name)
		}
	}
}

// FuzzChangeRecord: no change-file bytes panic or fail without a finding, and every accepted record
// (YAML or JSON) is written by both canonical forms to bytes that reload to the same model.
func FuzzChangeRecord(f *testing.F) {
	f.Add([]byte(handRecord), false)
	if w, err := os.ReadFile(filepath.Join("..", "..", "examples", "g1-walkthrough", "head", ".ai", "changes", "chg-0042", "change.yaml")); err == nil {
		f.Add(w, false)
	}
	tr := g1test.New(f)
	tr.Write()
	if j, err := os.ReadFile(filepath.Join(tr.ChangeDir(), "change.json")); err == nil {
		f.Add(j, true)
	} else {
		f.Fatal(err)
	}
	f.Add([]byte("schemaVersion: g1-change-1\n"), false)
	f.Add([]byte(`{"schemaVersion":"g1-change-1"}`), true)
	f.Fuzz(func(t *testing.T, data []byte, asJSON bool) {
		name := "change.yaml"
		if asJSON {
			name = "change.json"
		}
		ld := &loader{}
		m, err := ld.decodeChange(name, data)
		if err != nil {
			t.Fatalf("internal error: %v", err)
		}
		if m == nil {
			if len(ld.findings) == 0 {
				t.Fatal("refused without a finding")
			}
			return
		}
		roundTrip(t, mapChange(m), name)
	})
}

// FuzzChangeRecordStrings puts arbitrary strings into the free-text fields of a valid record: both
// canonical forms must agree on whether the record can be written, and a written record must read back
// unchanged (the seam between strconv.Quote and the YAML subset of internal/structural).
func FuzzChangeRecordStrings(f *testing.F) {
	for _, s := range [][4]string{
		{"Add order export", "Which format?", "v1", "generated docs only"},
		{"tab\there", "line\nbreak", "\u2028", "\u0085"},
		{"\x7f", "\ufeff", "\U0001F600", `back\slash "quoted"`},
		{"\xff", "a\x00b", "#not a comment", "key: value"},
		{" leading", "trailing ", "'single'", "\u00ad\u200b"},
	} {
		f.Add(s[0], s[1], s[2], s[3])
	}
	ld := &loader{}
	m, err := ld.decodeChange("change.yaml", []byte(handRecord))
	if err != nil || m == nil {
		f.Fatalf("hand record: %v %v", ld.findings, err)
	}
	f.Fuzz(func(t *testing.T, title, text, version, reason string) {
		c := mapChange(m)
		c.Title = title
		c.Decisions[0].Text = text
		c.Decisions[0].Resolution = reason
		c.Stages[0].Sources[0].Version = version
		c.RiskOverride.Reason = reason
		c.Events[0].Reason = text
		want := dump(t, c)
		accepted := map[string]bool{}
		var yamlFindings []govern.Finding
		for _, name := range []string{"change.yaml", "change.json"} {
			_, back, fs, err := encodeRecord(c, name)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			accepted[name] = len(fs) == 0
			if name == "change.yaml" {
				yamlFindings = fs
			}
			if len(fs) == 0 && dump(t, back) != want {
				t.Fatalf("%s: written, but reads back as another record", name)
			}
		}
		if accepted["change.yaml"] == accepted["change.json"] {
			return
		}
		// The one accepted asymmetry: D3a (internal/structural) refuses C0 controls other than TAB, LF
		// and CR, DEL and C1 in every YAML scalar, while the g1-change-1 label and text definitions and
		// the strict JSON parser allow them. A JSON-only record is fine; anything else is a defect.
		if accepted["change.json"] && d3Control(title+text+version+reason) {
			for _, f := range yamlFindings {
				if f.Code != "D3-CONTROL" {
					t.Fatalf("yaml refusal %v beyond D3-CONTROL", yamlFindings)
				}
			}
			return
		}
		t.Fatalf("yaml accepted %v (%v), json accepted %v for %q %q %q %q", accepted["change.yaml"], yamlFindings, accepted["change.json"], title, text, version, reason)
	})
}

// TestRecordRefusesLossyStrings is the regression test of a FuzzChangeRecordStrings finding: a value
// that is not UTF-8 (possible in a Unix command-line argument) was planned into change.json as U+FFFD,
// a stable but different value, while change.yaml refused it. `change init --format json` and
// `change decision add` on a change.json now refuse it (CHG-RECORD-INVALID); a real U+FFFD is kept.
func TestRecordRefusesLossyStrings(t *testing.T) {
	_, tg := emptyTree(t) // change.json
	if p, fs, err := PlanDecisionAdd(OSFS{}, tg, "blocking-question", "design", "Which \xc2 format?", ""); err != nil || p != nil ||
		len(fs) != 1 || fs[0].Code != CodeRecordInvalid {
		t.Fatalf("decision add: %v %v", fs, err)
	}
	mustPlan(t)(PlanDecisionAdd(OSFS{}, tg, "blocking-question", "design", "Which \ufffd format?", ""))
	tg.ChangeID = "chg-0002"
	for _, jsonForm := range []bool{true, false} {
		if p, fs, err := PlanInit(OSFS{}, tg, "Title \xc2", "human:mehmet", jsonForm); err != nil || p != nil || len(fs) != 1 || fs[0].Code != CodeRecordInvalid {
			t.Fatalf("init json=%v: %v %v", jsonForm, fs, err)
		}
	}
}

// TestTrailingDotNotAliased is the regression test of a FuzzConfinedPath finding: on Windows a
// deliverable or adapter path ending in a dot or space opened the file without it, so the same
// documents passed there and blocked on a non-aliasing OS. Every OS now gives the verdict of an absent file.
func TestTrailingDotNotAliased(t *testing.T) {
	codes := func(deliverable, adapter string) string {
		tr := g1test.New(t)
		tr.Design()
		st := tr.Change["stages"].([]any)[0].(map[string]any)
		st["deliverable"] = map[string]any{"path": deliverable, "sha256": g1test.Digest([]byte("# Design\n"))}
		tr.Policy["adapters"] = []any{map[string]any{"path": adapter}}
		return dump(t, check(t, tr.Write()).Codes)
	}
	absent := codes("absent.md", "AGENTS.md")
	for _, p := range []string{"design.md.", "design.md ", "design.md. "} {
		if got := codes(p, "AGENTS.md"); got != absent {
			t.Errorf("deliverable %q: %s, want %s", p, got, absent)
		}
	}
	if got, want := codes("design.md", "AGENTS.md."), codes("design.md", "ABSENT.md"); got != want {
		t.Errorf("adapter AGENTS.md.: %s, want %s", got, want)
	}
}

// d3Control reports whether s holds a character of the D3a control set of internal/structural.
func d3Control(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return r <= 0x08 || r == 0x0B || r == 0x0C || (r >= 0x0E && r <= 0x1F) || (r >= 0x7F && r <= 0x9F)
	})
}

// lifInvalid returns the ref of the LIF-EVENT-INVALID finding, "" without one.
func lifInvalid(fs []govern.Finding) string {
	for _, f := range fs {
		if f.Code == govern.CodeLifEventInvalid {
			return f.Ref
		}
	}
	return ""
}

// withEvents returns a copy of l whose change record carries events.
func withEvents(l *Loaded, events []govern.Event) *Loaded {
	n := *l
	c := copyChange(l.Input.Change)
	c.Events = append([]govern.Event(nil), events...)
	n.Input.Change = c
	return &n
}

// FuzzEventLog builds event logs through g1 (event requests checked by proposeEvent, as `gate event` and
// `change <type>` do) and asserts: no panic; an accepted event keeps the log valid; a refused
// LIF-EVENT-INVALID event, appended anyway, makes replay invalid at its position and the verdict
// blocked; status is deterministic and the same after both canonical forms; every prefix of a valid
// log is valid; editing an earlier event is detected at it or at the next one.
func FuzzEventLog(f *testing.F) {
	f.Add([]byte{0, 0, 0, 3, 0, 0, 0, 1, 1, 3, 1, 1, 0, 2, 2, 3, 2, 2})
	f.Add([]byte{0, 0, 0, 1, 0, 1, 0, 0, 1, 3, 0, 1, 4, 1, 1, 5, 0, 0})
	f.Add([]byte{0x80, 1, 0, 3, 2, 2, 0x84, 0, 0})
	f.Add([]byte{0, 0, 0, 2, 0, 0x40, 0, 0, 0x22, 3, 0, 0})
	tr := g1test.New(f)
	tr.Design()
	l, fs, err := Load(tr.Write(), OSFS{})
	if err != nil || len(fs) > 0 {
		f.Fatalf("baseline: %v %v", fs, err)
	}
	types := []string{govern.EventClaim, govern.EventHandoff, govern.EventRelease, govern.EventSubmit, govern.EventReturn, govern.EventReopen}
	stages := []string{"design", "implementation", "review"}
	actors := []govern.Actor{{Kind: "agent", ID: "session-1", Tool: "claude-code"}, {Kind: "agent", ID: "session-2"}, {Kind: "agent", ID: "session-3"}, {Kind: "human", ID: "mehmet"}}
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 3*40 {
			ops = ops[:3*40]
		}
		var log []govern.Event
		cur := withEvents(l, nil)
		forced := false
		for i := 0; i+2 < len(ops); i += 3 {
			typ := types[int(ops[i]&0x3f)%len(types)]
			stage := stages[int(ops[i+1]&0x3f)%len(stages)]
			actor := actors[int(ops[i+2]&0x0f)%len(actors)]
			n := max(0, 2*len(log)+int(ops[i+2]>>5)-2)
			at := g1test.EventTime(n)
			if ops[i+1]&0x80 != 0 {
				at = g1test.EventTime(300) // after now plus the clock skew
			}
			er := map[string]any{"schemaVersion": "g1-event-request-1", "request": "-", "type": typ, "stage": stage, "actor": actorMap(actor), "at": at}
			switch typ {
			case govern.EventHandoff:
				er["to"] = actorMap(actors[(int(ops[i+2]&0x0f)+1+int(ops[i+1]>>6&1)*3)%len(actors)])
			case govern.EventReturn:
				er["target"] = stages[int(ops[i+2]>>4)%len(stages)]
			}
			if typ != govern.EventClaim && typ != govern.EventSubmit && ops[i]&0x40 == 0 {
				er["reason"] = "rework"
			}
			if diags, err := Validate("g1-event-request-1", er); err != nil || len(diags) > 0 {
				t.Fatalf("test built an invalid event request: %v %v", diags, err)
			}
			doc, efs, err := proposeEvent(er, cur, OSFS{})
			if err != nil {
				t.Fatal(err)
			}
			if doc != nil {
				if len(efs) > 0 {
					t.Fatalf("event and findings: %v", efs)
				}
				log = append(log, mapEvent(eventMap(doc)))
				cur = withEvents(l, log)
				if ref := lifInvalid(statusOf(cur, nil).Findings); ref != "" {
					t.Fatalf("accepted event %d makes the log invalid at %s", len(log), ref)
				}
				continue
			}
			if len(efs) == 0 {
				t.Fatal("refused without a finding")
			}
			ref := lifInvalid(efs)
			if ref == "" || ops[i]&0x80 == 0 {
				continue
			}
			// Append the refused event anyway, as a hand edit would.
			ev := mapEvent(er)
			ev.Seq, ev.Prev = govern.NextLink(log)
			if typ == govern.EventSubmit {
				ev.DeliverableSHA256 = l.Input.Deliverables[stage].SHA256
			}
			log = append(log, ev)
			cur = withEvents(l, log)
			forced = true
			st := statusOf(cur, nil)
			if got := lifInvalid(st.Findings); got != ref || st.Valid || st.Result == string(govern.ResultPass) {
				t.Fatalf("forced invalid event %s: replay says %q valid=%v result=%s", ref, got, st.Valid, st.Result)
			}
			if r := checkOf(cur, nil); r.Result == govern.ResultPass {
				t.Fatal("an invalid log passed the gate")
			}
			break
		}
		st := statusOf(cur, nil)
		if dump(t, st) != dump(t, statusOf(cur, nil)) || dump(t, checkOf(cur, nil)) != dump(t, checkOf(cur, nil)) {
			t.Fatal("not deterministic")
		}
		for _, name := range []string{"change.yaml", "change.json"} {
			_, back, rfs, err := encodeRecord(cur.Input.Change, name)
			if err == nil && forced && len(rfs) > 0 && rfs[0].Code == CodeSchemaInvalid {
				continue // a hand-appended refused event may lack a field the record schema requires
			}
			if err != nil || len(rfs) > 0 {
				t.Fatalf("%s: %v %v", name, rfs, err)
			}
			again := *cur
			again.Input.Change = back
			if dump(t, statusOf(&again, nil)) != dump(t, st) {
				t.Fatalf("%s: status differs after the canonical round trip", name)
			}
		}
		if lifInvalid(st.Findings) != "" {
			if checkOf(cur, nil).Result == govern.ResultPass {
				t.Fatal("an invalid log passed the gate")
			}
			return
		}
		for k := range log {
			if ref := lifInvalid(statusOf(withEvents(l, log[:k]), nil).Findings); ref != "" {
				t.Fatalf("prefix of %d events of a valid log is invalid at %s", k, ref)
			}
		}
		if len(log) >= 2 {
			k := int(ops[0]) % (len(log) - 1)
			edited := append([]govern.Event(nil), log...)
			edited[k].Actor.ID = "tampered"
			tl := withEvents(l, edited)
			ref := lifInvalid(statusOf(tl, nil).Findings)
			if ref != strconv.Itoa(k+1) && ref != strconv.Itoa(k+2) {
				t.Fatalf("edit of event %d detected at %q", k+1, ref)
			}
			if checkOf(tl, nil).Result == govern.ResultPass {
				t.Fatal("an edited log passed the gate")
			}
		}
	})
}

// FuzzConfinedPath: confinedRel accepts only relative slash paths without an empty, "." or ".." segment,
// a backslash, a colon or NUL (so no absolute, drive, UNC or stream path); a refused path is ErrBadPath
// for every Beneath operation. Whatever the OS makes of an accepted name (device names, trailing dots
// or spaces), a read beneath the root never returns a byte from outside it and a write beneath a root
// never creates or changes anything outside it.
func FuzzConfinedPath(f *testing.F) {
	for _, s := range []string{"a", "a.md", "d/b.md", "../outside", "..", ".", "", "/etc/passwd", "C:/x", "c:x", `\\server\share`,
		"//server/share", "a\x00b", "NUL", "CON", "con.txt", "COM1", "d/NUL", "CONIN$", "a.", "a ", "a. ", "d/b.md.", "d./b.md",
		"d/./b.md", "d//b.md", "a::$DATA", `\\?\C:\x`, "d/../a", "~", "...", ". ", ".. ", "d/.. ", "..\u00a0", "a/", "\u2215etc"} {
		f.Add(s)
	}
	base := f.TempDir()
	root, wroot := filepath.Join(base, "root"), filepath.Join(base, "w")
	for name, content := range map[string]string{"outside": "OUT", "root/a": "IN:a", "root/a.md": "IN:a.md", "root/d/b.md": "IN:d/b.md", "rootx/a": "OUT"} {
		p := filepath.Join(base, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			f.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			f.Fatal(err)
		}
	}
	listing := func() string {
		var out []string
		filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
			if p == wroot {
				return filepath.SkipDir
			}
			rel, _ := filepath.Rel(base, p)
			out = append(out, rel)
			return nil
		})
		return strings.Join(out, "|")
	}
	before := listing()
	f.Fuzz(func(t *testing.T, rel string) {
		if err := os.RemoveAll(wroot); err != nil {
			t.Skip("scratch root not removable:", err)
		}
		if err := os.Mkdir(wroot, 0o755); err != nil {
			t.Fatal(err)
		}
		fsys := OSFS{}
		if !confinedRel(rel) {
			_, rerr := fsys.ReadFileBeneath(root, rel, 64)
			merr := fsys.MkdirAllBeneath(wroot, rel)
			werr := fsys.ReplaceBeneath(wroot, rel, nil, false, []byte("IN:w"))
			_, lerr := fsys.LockBeneath(wroot, rel)
			for _, err := range []error{rerr, merr, werr, lerr} {
				if !errors.Is(err, ErrBadPath) {
					t.Fatalf("refused path %q: %v", rel, err)
				}
			}
			return
		}
		p := filepath.FromSlash(rel)
		if strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\\:\x00") || filepath.IsAbs(p) || filepath.VolumeName(p) != "" {
			t.Fatalf("accepted %q", rel)
		}
		for _, seg := range strings.Split(rel, "/") {
			if seg == "" || seg == "." || seg == ".." {
				t.Fatalf("accepted %q with segment %q", rel, seg)
			}
		}
		if j := filepath.Join(root, p); !strings.HasPrefix(j, root+string(filepath.Separator)) {
			t.Fatalf("accepted %q joins to %q", rel, j)
		}
		// A read returns the file of exactly that name (letter case is the file system's): never a byte
		// from outside the root, nor another name the OS aliases to it (a trailing dot or space on Windows).
		if data, err := fsys.ReadFileBeneath(root, rel, 64); err == nil && !strings.EqualFold(string(data), "IN:"+rel) {
			t.Fatalf("read of %q returned %q", rel, data)
		}
		fsys.MkdirAllBeneath(wroot, rel)
		os.RemoveAll(wroot)
		os.Mkdir(wroot, 0o755)
		if err := fsys.ReplaceBeneath(wroot, rel, nil, false, []byte("IN:w")); err == nil {
			if data, err := fsys.ReadFileBeneath(wroot, rel, 64); err != nil || string(data) != "IN:w" {
				t.Fatalf("written %q reads back %q %v", rel, data, err)
			}
		}
		if unlock, err := fsys.LockBeneath(wroot, rel); err == nil {
			unlock()
		}
		if got := listing(); got != before {
			t.Fatalf("operations on %q changed the tree outside the root:\n%s\n%s", rel, got, before)
		}
		if data, err := os.ReadFile(filepath.Join(base, "outside")); err != nil || string(data) != "OUT" {
			t.Fatalf("outside file changed: %q %v", data, err)
		}
	})
}

// member is one object member or array element of a document, as a path of keys and indexes.
type member []any

func members(v any, at member, out *[]member) {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := append(append(member{}, at...), k)
			*out = append(*out, p)
			members(x[k], p, out)
		}
	case []any:
		for i, c := range x {
			p := append(append(member{}, at...), i)
			*out = append(*out, p)
			members(c, p, out)
		}
	}
}

// edit returns v with the member at p deleted (op 0), set to s (op 1) or set to null (op 2). v is a
// fresh copy owned by the caller.
func edit(v any, p member, op byte, s string) any {
	if len(p) == 0 {
		switch op % 3 {
		case 1:
			return s
		default:
			return nil
		}
	}
	switch x := v.(type) {
	case map[string]any:
		k := p[0].(string)
		if len(p) == 1 && op%3 == 0 {
			delete(x, k)
			return x
		}
		x[k] = edit(x[k], p[1:], op, s)
		return x
	case []any:
		i := p[0].(int)
		if len(p) == 1 && op%3 == 0 {
			return append(x[:i:i], x[i+1:]...)
		}
		x[i] = edit(x[i], p[1:], op, s)
		return x
	}
	return v
}

// FuzzCheckMutation removes or replaces one member of one document of a passing merge-phase tree and
// asserts: Check never fails or panics, pass holds exactly when there is no code, the verdict is
// deterministic, and a document made schema-invalid (a required member removed, a wrong type or value)
// or given another schemaVersion stops loading with SCHEMA-INVALID or SCHEMA-VERSION-UNSUPPORTED on
// that document, never a pass.
func FuzzCheckMutation(f *testing.F) {
	tr := g1test.New(f)
	req := tr.Write()
	for _, ga := range [][2]string{{"g-design", "ayse"}, {"g-review", "burak"}, {"g-final", "ayse"}} {
		a, fs, err := SignApproval(tr.SignRequest(ga[0], ga[1], "", nil), OSFS{})
		if err != nil || len(fs) > 0 {
			f.Fatalf("sign: %v %v", fs, err)
		}
		b, _ := a.Marshal()
		tr.AddApproval(ga[0]+"-"+ga[1]+".json", b)
	}
	if r, err := Check(req, OSFS{}); err != nil || r.Result != govern.ResultPass {
		f.Fatalf("baseline does not pass: %v %v", r.Codes, err)
	}
	type doc struct {
		ref, token, file string
		data             []byte
		paths            []member
	}
	var docs []doc
	for _, d := range [][3]string{{"request", "g1-request-1", "request.json"}, {"policy", "g1-policy-1", "trusted/policy.json"},
		{"change", "g1-change-1", "head/" + g1test.ChangeRel + "/change.json"}, {"subject", "g1-subject-1", "subject.json"}, {"checks", "g1-checks-1", "checks.json"}} {
		data, err := os.ReadFile(tr.Path(d[2]))
		if err != nil {
			f.Fatal(err)
		}
		v, code := decodeStrict(data)
		if code != "" {
			f.Fatal(code)
		}
		var ps []member
		members(v, nil, &ps)
		docs = append(docs, doc{ref: d[0], token: d[1], file: tr.Path(d[2]), data: data, paths: ps})
	}
	for i := range docs {
		f.Add(byte(i), uint16(0), byte(0), "")
		f.Add(byte(i), uint16(7), byte(1), "x")
		f.Add(byte(i), uint16(3), byte(2), "")
	}
	f.Fuzz(func(t *testing.T, which byte, pick uint16, op byte, s string) {
		d := docs[int(which)%len(docs)]
		p := d.paths[int(pick)%len(d.paths)]
		v, _ := decodeStrict(d.data)
		v = edit(v, p, op, s)
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(d.file, data, 0o644); err != nil {
			t.Fatal(err)
		}
		defer os.WriteFile(d.file, d.data, 0o644)
		r, err := Check(req, OSFS{})
		if err != nil {
			t.Fatalf("%s %v op %d: %v", d.ref, p, op%3, err)
		}
		if (r.Result == govern.ResultPass) != (len(r.Codes) == 0) {
			t.Fatalf("result %s with codes %v", r.Result, r.Codes)
		}
		for _, c := range r.Codes {
			if c == govern.CodeInInternal {
				t.Fatalf("internal error: %s", dump(t, r))
			}
		}
		if r2, _ := Check(req, OSFS{}); dump(t, r2) != dump(t, r) {
			t.Fatal("not deterministic")
		}
		m, _ := v.(map[string]any)
		want := ""
		if sv, _ := m["schemaVersion"].(string); sv != d.token {
			want = CodeVersionUnsupported
		} else if diags, err := Validate(d.token, m); err != nil {
			t.Fatal(err)
		} else if len(diags) > 0 {
			want = CodeSchemaInvalid
		}
		if want == "" {
			return
		}
		if r.Result == govern.ResultPass {
			t.Fatalf("%s %v op %d: schema-invalid document passed", d.ref, p, op%3)
		}
		for _, fd := range r.Findings {
			if fd.Code == want && fd.Ref == d.ref {
				return
			}
		}
		t.Fatalf("%s %v op %d: want %s on %s, got %s", d.ref, p, op%3, want, d.ref, dump(t, r.Findings))
	})
}
