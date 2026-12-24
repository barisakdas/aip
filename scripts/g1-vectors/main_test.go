package main

import (
	"encoding/json"
	"testing"
)

func TestFindingMatch(t *testing.T) {
	got := []finding{{Code: "POL-FLOOR-MONOTONIC", GateID: "g-design"}, {Code: "APR-ENTRY-INVALID", Ref: "approvals/bad%2Bname.json"}}
	for _, want := range []finding{{Code: "POL-FLOOR-*"}, {Code: "POL-FLOOR-MONOTONIC", GateID: "g-design"}, {Code: "APR-ENTRY-INVALID", Ref: "approvals/bad%2Bname.json"}} {
		if checkFindings("finding", got, []finding{want}) != nil {
			t.Fatalf("did not match %+v", want)
		}
	}
	for _, want := range []finding{{Code: "POL-FLOOR"}, {Code: "POL-*", GateID: "g-final"}, {Code: "APR-ENTRY-INVALID", Ref: "approvals/bad+name.json"}, {Code: "X", Path: "/p"}} {
		if checkFindings("finding", got, []finding{want}) == nil {
			t.Fatalf("matched %+v", want)
		}
	}
}

func TestEnvelopeLine(t *testing.T) {
	line, err := envelopeLine("case", map[string]json.RawMessage{"check": json.RawMessage(`{ "ok": true }`)})
	if err != nil || line != `  "case": {"check":{"ok":true}},`+"\n" {
		t.Fatalf("got %q, %v", line, err)
	}
}

func TestExactEnvelope(t *testing.T) {
	want := []byte(`{"data":{"findings":[{"code":"a"}],"notices":[]},"ok":false}`)
	if !sameEnvelope([]byte(`{ "ok":false, "data":{"notices":[],"findings":[{"code":"a"}]}}`), want) {
		t.Fatal("object ordering matters")
	}
	for _, bad := range []string{
		`{"data":{"findings":[{"code":"a"},{"code":"b"}],"notices":[]},"ok":false}`,
		`{"data":{"findings":[],"notices":[]},"ok":false}`,
		`{"data":{"findings":[{"code":"a"}],"notices":null},"ok":false}`,
		`{"data":{"findings":[{"code":"a"}],"notices":[]},"ok":false,"extra":1}`,
		`{"data":{"findings":[{"code":"a"}],"notices":[]}}`,
		string(want) + " {}",
	} {
		if sameEnvelope([]byte(bad), want) {
			t.Fatalf("accepted %s", bad)
		}
	}
}
