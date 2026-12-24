package authority

import (
	"crypto/ed25519"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func TestVerifySignedPositive(t *testing.T) {
	f := newFixture(t)
	s := sign(t, f.ayse, baseStatement(), "approvals/a.json")
	v, r := Verify(f.approvers, "chg-0001", f.now, []Signed{s}, nil)
	want := []Verified{{ApproverID: "ayse", GateID: "g-design", Decision: "approve",
		SubjectDigest: subjectA, PolicyDigest: policyA, Source: SourceSigned, Ref: "approvals/a.json"}}
	if len(r) != 0 || !reflect.DeepEqual(v, want) {
		t.Fatalf("v=%v r=%v", v, r)
	}
}

func TestVerifyAttestedPositive(t *testing.T) {
	f := newFixture(t)
	v, r := Verify(f.approvers, "chg-0001", f.now, nil, []Attested{baseAttested()})
	want := []Verified{{ApproverID: "ayse", GateID: "g-final", Decision: "approve",
		SubjectDigest: subjectA, PolicyDigest: policyA, Source: SourceAttested, Ref: "attestations.json#0"}}
	if len(r) != 0 || !reflect.DeepEqual(v, want) {
		t.Fatalf("v=%v r=%v", v, r)
	}
}

func TestVerifyEmpty(t *testing.T) {
	v, r := Verify(nil, "chg-0001", newFixture(t).now, nil, nil)
	if v != nil || r != nil {
		t.Fatalf("v=%v r=%v", v, r)
	}
}

func TestSignedRejectionCodes(t *testing.T) {
	f := newFixture(t)
	good := sign(t, f.ayse, baseStatement(), "a.json")
	cases := []struct {
		name string
		in   func() Signed
		code string
	}{
		{"unknown approver", func() Signed {
			s := baseStatement()
			s.ApproverID = "carol"
			return sign(t, f.ayse, s, "a.json")
		}, CodeUnknownApprover},
		{"unknown key", func() Signed {
			s := baseStatement()
			s.KeyID = "k2"
			return sign(t, f.ayse, s, "a.json")
		}, CodeUnknownKey},
		{"bad signature bit flip", func() Signed {
			s := good
			s.Signature = append([]byte(nil), good.Signature...)
			s.Signature[0] ^= 1
			return s
		}, CodeBadSignature},
		{"no signature", func() Signed { s := good; s.Signature = nil; return s }, CodeBadSignature},
		{"short signature", func() Signed { s := good; s.Signature = good.Signature[:63]; return s }, CodeBadSignature},
		{"long signature", func() Signed { s := good; s.Signature = append(append([]byte(nil), good.Signature...), 0); return s }, CodeBadSignature},
		{"wrong change", func() Signed {
			s := baseStatement()
			s.ChangeID = "chg-0002"
			return sign(t, f.ayse, s, "a.json")
		}, CodeWrongChange},
		{"not yet valid", func() Signed {
			s := baseStatement()
			s.IssuedAt, s.ExpiresAt = "2026-12-10T00:00:00Z", "2026-12-11T00:00:00Z"
			return sign(t, f.ayse, s, "a.json")
		}, CodeNotYetValid},
		{"expired", func() Signed {
			s := baseStatement()
			s.IssuedAt, s.ExpiresAt = "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"
			return sign(t, f.ayse, s, "a.json")
		}, CodeExpired},
		{"malformed schema", func() Signed { s := good; s.SchemaVersion = "x"; return s }, CodeMalformedSchema},
		{"malformed decision", func() Signed { s := good; s.Decision = "ok"; return s }, CodeMalformedDecision},
		{"malformed time", func() Signed { s := good; s.IssuedAt = "yesterday"; return s }, CodeMalformedTime},
		{"malformed window", func() Signed { s := good; s.ExpiresAt = s.IssuedAt; return s }, CodeMalformedWindow},
		{"malformed empty field", func() Signed { s := good; s.KeyID = ""; return s }, CodeMalformedField},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, code := one(t, f, f.now, []Signed{c.in()}, nil); code != c.code {
				t.Fatalf("code = %q, want %q", code, c.code)
			}
		})
	}
}

func TestAttestedRejectionCodes(t *testing.T) {
	f := newFixture(t)
	f.approvers = append(f.approvers,
		Approver{ID: "carol", PlatformIDs: []string{"github:shared"}},
		Approver{ID: "dave", PlatformIDs: []string{"github:shared"}},
		Approver{ID: "eve", PlatformIDs: []string{"github:eve"}},
		Approver{ID: "eve"},
		Approver{ID: "Bad Id", PlatformIDs: []string{"github:badid"}},
	)
	cases := []struct {
		name string
		mut  func(*Attested)
		code string
	}{
		{"ok reject decision", func(a *Attested) { a.Decision = "reject" }, ""},
		{"unknown platform", func(a *Attested) { a.PlatformID = "github:mallory" }, CodeUnknownApprover},
		{"shared platform", func(a *Attested) { a.PlatformID = "github:shared" }, CodeAmbiguousPlatform},
		{"duplicate approver id", func(a *Attested) { a.PlatformID = "github:eve" }, CodeAmbiguousApprover},
		{"approver id not an id", func(a *Attested) { a.PlatformID = "github:badid" }, CodeAmbiguousApprover},
		{"wrong change", func(a *Attested) { a.ChangeID = "chg-0002" }, CodeWrongChange},
		{"not yet valid", func(a *Attested) { a.IssuedAt = "2026-12-09T12:30:01Z" }, CodeNotYetValid},
		{"at now valid", func(a *Attested) { a.IssuedAt = "2026-12-09T12:30:00Z" }, ""},
		{"empty platform", func(a *Attested) { a.PlatformID = "" }, CodeMalformedField},
		{"newline platform", func(a *Attested) { a.PlatformID = "github:ayse\n" }, CodeMalformedField},
		{"bad decision", func(a *Attested) { a.Decision = "lgtm" }, CodeMalformedDecision},
		{"bad gate", func(a *Attested) { a.GateID = "G" }, CodeMalformedField},
		{"bad digest", func(a *Attested) { a.SubjectDigest = "abc" }, CodeMalformedField},
		{"bad time", func(a *Attested) { a.IssuedAt = "2026-12-09T12:00:00+00:00" }, CodeMalformedTime},
		{"empty reason", func(a *Attested) { a.Reason = "" }, CodeMalformedField},
		{"control reason", func(a *Attested) { a.Reason = "ok\x1b[2J" }, CodeMalformedField},
		{"long reason", func(a *Attested) { a.Reason = strings.Repeat("r", MaxReason+1) }, CodeMalformedField},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := baseAttested()
			c.mut(&a)
			if _, code := one(t, f, f.now, nil, []Attested{a}); code != c.code {
				t.Fatalf("code = %q, want %q", code, c.code)
			}
		})
	}
}

// Changing any one of the eleven signed fields after signing must not verify.
func TestTamperEachField(t *testing.T) {
	f := newFixture(t)
	good := sign(t, f.ayse, baseStatement(), "a.json")
	alt := []string{"g1-approval-1x", "chg-0002", "g-final", "reject", strings.Repeat("c", 64),
		strings.Repeat("d", 64), "bob", "k2", "2026-12-09T10:00:00Z", "2026-12-17T11:00:00Z", "Approved without reading"}
	for i, v := range alt {
		s := good
		setField(&s.Statement, i, v)
		got, code := one(t, f, f.now, []Signed{s}, nil)
		if got != nil {
			t.Fatalf("field %d tampered but verified", i)
		}
		switch i {
		case 0:
			if code != CodeMalformedSchema {
				t.Fatalf("field %d: %s", i, code)
			}
		case 7:
			if code != CodeUnknownKey {
				t.Fatalf("field %d: %s", i, code)
			}
		default:
			// The signature check precedes change and window checks, so a
			// tampered change id reports the signature, not the change.
			if code != CodeBadSignature {
				t.Fatalf("field %d: %s", i, code)
			}
		}
	}
}

// A genuine approval for one change replayed on another is refused.
func TestReplayOnOtherChange(t *testing.T) {
	f := newFixture(t)
	s := sign(t, f.ayse, baseStatement(), "a.json")
	_, r := Verify(f.approvers, "chg-0099", f.now, []Signed{s}, []Attested{baseAttested()})
	if len(r) != 2 || r[0].Code != CodeWrongChange || r[1].Code != CodeWrongChange {
		t.Fatalf("r = %v", r)
	}
}

func TestExpiryBoundaries(t *testing.T) {
	f := newFixture(t)
	s := sign(t, f.ayse, baseStatement(), "a.json")
	for _, c := range []struct {
		now, code string
	}{
		{"2026-12-09T10:59:59.999999999Z", CodeNotYetValid},
		{tIssued, ""},
		{"2026-12-16T10:59:59.999999999Z", ""},
		{tExpires, CodeExpired},
		{"2026-12-16T11:00:00.000000001Z", CodeExpired},
	} {
		if _, code := one(t, f, mustTime(t, c.now), []Signed{s}, nil); code != c.code {
			t.Errorf("now %s: code %q, want %q", c.now, code, c.code)
		}
	}
}

func TestKeyConfusion(t *testing.T) {
	f := newFixture(t)
	// Signed by bob's key but claims ayse/k1: both approvers have a key "k1".
	s := sign(t, f.bob, baseStatement(), "a.json")
	if _, code := one(t, f, f.now, []Signed{s}, nil); code != CodeBadSignature {
		t.Fatalf("cross-approver key: %s", code)
	}
	// Signed by ayse's key but claims bob/k1.
	st := baseStatement()
	st.ApproverID = "bob"
	if _, code := one(t, f, f.now, []Signed{sign(t, f.ayse, st, "a.json")}, nil); code != CodeBadSignature {
		t.Fatalf("cross-approver claim: %s", code)
	}
	// Key k2 exists only for bob; ayse/k2 must be unknown even when signed by it.
	f.approvers[1].Keys = append(f.approvers[1].Keys, Key{ID: "k2", Public: f.aysePub})
	st = baseStatement()
	st.KeyID = "k2"
	if _, code := one(t, f, f.now, []Signed{sign(t, f.ayse, st, "a.json")}, nil); code != CodeUnknownKey {
		t.Fatalf("key present only elsewhere: %s", code)
	}
	// A key that is not in the trusted list at all (e.g. added to the change's
	// own policy copy) is not consulted.
	_, rogue := newKey(t)
	if _, code := one(t, f, f.now, []Signed{sign(t, rogue, baseStatement(), "a.json")}, nil); code != CodeBadSignature {
		t.Fatalf("rogue key: %s", code)
	}
}

func TestAmbiguousConfiguration(t *testing.T) {
	f := newFixture(t)
	s := sign(t, f.ayse, baseStatement(), "a.json")

	dupApprover := append([]Approver(nil), f.approvers...)
	dupApprover = append(dupApprover, Approver{ID: "ayse", Keys: []Key{{ID: "k9", Public: f.bobPub}}})
	if v, r := Verify(dupApprover, "chg-0001", f.now, []Signed{s}, []Attested{baseAttested()}); v != nil ||
		len(r) != 2 || r[0].Code != CodeAmbiguousApprover || r[1].Code != CodeAmbiguousApprover {
		t.Fatalf("duplicate approver: v=%v r=%v", v, r)
	}

	dupKey := append([]Approver(nil), f.approvers...)
	dupKey[0] = Approver{ID: "ayse", Keys: []Key{{ID: "k1", Public: f.aysePub}, {ID: "k1", Public: f.bobPub}}}
	if _, code := one(t, fixture{approvers: dupKey}, f.now, []Signed{s}, nil); code != CodeAmbiguousKey {
		t.Fatalf("duplicate key: %s", code)
	}

	// The same platform id listed twice by one approver is not ambiguous.
	f.approvers[0].PlatformIDs = []string{"github:ayse", "github:ayse"}
	if _, code := one(t, f, f.now, nil, []Attested{baseAttested()}); code != "" {
		t.Fatalf("repeated platform id in one approver: %s", code)
	}
}

func TestWrongLengthPublicKeyNoPanic(t *testing.T) {
	f := newFixture(t)
	s := sign(t, f.ayse, baseStatement(), "a.json")
	for _, pub := range []ed25519.PublicKey{nil, {}, f.aysePub[:31], append(append(ed25519.PublicKey(nil), f.aysePub...), 0)} {
		f.approvers[0].Keys = []Key{{ID: "k1", Public: pub}}
		if _, code := one(t, f, f.now, []Signed{s}, nil); code != CodeMalformedKey {
			t.Fatalf("len %d: %s", len(pub), code)
		}
	}
}

func TestDomainSeparation(t *testing.T) {
	f := newFixture(t)
	st := baseStatement()
	full := st.Bytes()
	for name, msg := range map[string][]byte{
		"no prefix":     full[len(domain):],
		"no nul":        append([]byte("AIP-G1-APPROVAL"), full[len(domain):]...),
		"other prefix":  append([]byte("AIP-G1-OTHER\x00"), full[len(domain):]...),
		"no final line": full[:len(full)-1],
	} {
		s := Signed{Statement: st, Signature: ed25519.Sign(f.ayse, msg), Ref: "a.json"}
		if _, code := one(t, f, f.now, []Signed{s}, nil); code != CodeBadSignature {
			t.Errorf("%s: %s", name, code)
		}
	}
}

func TestDistinctChronologyProofsAreRetained(t *testing.T) {
	f := newFixture(t)
	s1 := sign(t, f.ayse, baseStatement(), "approvals/b.json")
	st := baseStatement()
	st.IssuedAt = "2026-12-09T11:30:00Z"
	s2 := sign(t, f.ayse, st, "approvals/a.json")
	att := baseAttested()
	att.GateID = "g-design"
	v, r := Verify(f.approvers, "chg-0001", f.now, []Signed{s1, s2, s1}, []Attested{att})
	if len(r) != 0 || len(v) != 3 {
		t.Fatalf("v=%v r=%v", v, r)
	}
	if v[0].Source != SourceAttested {
		t.Fatalf("kept %v; want first in sort order", v[0])
	}
	// A different decision or subject is not a duplicate.
	st.Decision = "reject"
	s3 := sign(t, f.ayse, st, "approvals/c.json")
	st = baseStatement()
	st.SubjectDigest = strings.Repeat("e", 64)
	s4 := sign(t, f.ayse, st, "approvals/d.json")
	v, _ = Verify(f.approvers, "chg-0001", f.now, []Signed{s1, s2, s3, s4}, nil)
	if len(v) != 4 {
		t.Fatalf("v=%v", v)
	}
}

func TestOutputDeterministic(t *testing.T) {
	f := newFixture(t)
	var signed []Signed
	var att []Attested
	for i, gate := range []string{"g-final", "g-design", "g-build", "risk-override"} {
		st := baseStatement()
		st.GateID = gate
		signed = append(signed, sign(t, f.ayse, st, "approvals/"+gate+".json"))
		st.ApproverID = "bob"
		signed = append(signed, sign(t, f.bob, st, "approvals/bob-"+gate+".json"))
		bad := sign(t, f.ayse, st, "approvals/bad-"+gate+".json") // wrong signer
		signed = append(signed, bad)
		a := baseAttested()
		a.GateID = gate
		a.Ref = "att#" + string(rune('0'+i))
		att = append(att, a)
		a.ChangeID = "chg-0002"
		a.Ref = "att#x" + string(rune('0'+i))
		att = append(att, a)
	}
	v0, r0 := Verify(f.approvers, "chg-0001", f.now, signed, att)
	if len(v0) != 12 || len(r0) != 8 {
		t.Fatalf("v=%d r=%d", len(v0), len(r0))
	}
	for i := 1; i < len(v0); i++ {
		if lessVerified(v0[i], v0[i-1]) {
			t.Fatal("verified not sorted")
		}
	}
	rng := rand.New(rand.NewSource(1))
	for n := 0; n < 50; n++ {
		s := append([]Signed(nil), signed...)
		a := append([]Attested(nil), att...)
		rng.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
		rng.Shuffle(len(a), func(i, j int) { a[i], a[j] = a[j], a[i] })
		v, r := Verify(f.approvers, "chg-0001", f.now, s, a)
		if !reflect.DeepEqual(v, v0) || !reflect.DeepEqual(r, r0) {
			t.Fatal("output depends on input order")
		}
	}
}

func TestRejectionHidesMalformedGate(t *testing.T) {
	f := newFixture(t)
	s := sign(t, f.ayse, baseStatement(), "a.json")
	s.GateID = "g\nfake"
	_, r := Verify(f.approvers, "chg-0001", f.now, []Signed{s, s}, nil)
	if len(r) != 1 || r[0].GateID != "" || r[0].Ref != "a.json" {
		t.Fatalf("r = %v", r)
	}
}
