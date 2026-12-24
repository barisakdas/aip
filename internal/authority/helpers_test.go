package authority

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

var (
	subjectA = strings.Repeat("a", 64)
	policyA  = strings.Repeat("b", 64)
	tIssued  = "2026-12-09T11:00:00Z"
	tExpires = "2026-12-16T11:00:00Z"
)

func mustTime(t testing.TB, s string) time.Time {
	t.Helper()
	v, err := ParseTime(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func newKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func baseStatement() Statement {
	return Statement{SchemaVersion: SchemaVersion, ChangeID: "chg-0001", GateID: "g-design", Decision: "approve",
		SubjectDigest: subjectA, PolicyDigest: policyA, ApproverID: "ayse", KeyID: "k1",
		IssuedAt: tIssued, ExpiresAt: tExpires, Reason: "Design reviewed"}
}

func sign(t testing.TB, priv ed25519.PrivateKey, s Statement, ref string) Signed {
	t.Helper()
	sig, err := Sign(priv, s)
	if err != nil {
		t.Fatal(err)
	}
	return Signed{Statement: s, Signature: sig, Ref: ref}
}

type fixture struct {
	approvers       []Approver
	ayse, bob       ed25519.PrivateKey
	aysePub, bobPub ed25519.PublicKey
	now             time.Time
}

func newFixture(t testing.TB) fixture {
	t.Helper()
	ap, a := newKey(t)
	bp, b := newKey(t)
	return fixture{
		approvers: []Approver{
			{ID: "ayse", Roles: []string{"design-authority"}, Keys: []Key{{ID: "k1", Public: ap}}, PlatformIDs: []string{"github:ayse"}},
			{ID: "bob", Roles: []string{"change-authority"}, Keys: []Key{{ID: "k1", Public: bp}}, PlatformIDs: []string{"github:bob"}},
		},
		ayse: a, bob: b, aysePub: ap, bobPub: bp,
		now: mustTime(t, "2026-12-09T12:30:00Z"),
	}
}

func baseAttested() Attested {
	return Attested{PlatformID: "github:ayse", ChangeID: "chg-0001", GateID: "g-final", Decision: "approve",
		SubjectDigest: subjectA, PolicyDigest: policyA, IssuedAt: "2026-12-09T12:00:00Z", Reason: "Looks good", Ref: "attestations.json#0"}
}

// one runs Verify on a single input and returns its single outcome.
func one(t *testing.T, f fixture, now time.Time, s []Signed, a []Attested) ([]Verified, string) {
	t.Helper()
	v, r := Verify(f.approvers, "chg-0001", now, s, a)
	if len(v)+len(r) != 1 {
		t.Fatalf("want exactly one outcome, got %v %v", v, r)
	}
	if len(r) == 1 {
		return nil, r[0].Code
	}
	return v, ""
}
