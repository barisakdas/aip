package authority

import (
	"crypto/ed25519"
	"testing"
)

// FuzzVerify mutates one statement field, the signature and the trusted key.
// Verify must never panic, and a statement that differs from the signed one
// must never verify under the original signature.
func FuzzVerify(f *testing.F) {
	pub, priv := newKey(f)
	orig := baseStatement()
	sig, err := Sign(priv, orig)
	if err != nil {
		f.Fatal(err)
	}
	now := mustTime(f, "2026-12-09T12:30:00Z")

	f.Add(uint8(0), "g1-approval-1", []byte{}, uint8(0), []byte{})
	f.Add(uint8(1), "chg-0001\ng-design", []byte{1}, uint8(1), []byte{1, 2, 3})
	f.Add(uint8(2), "g-design\x00", []byte{0xff}, uint8(2), make([]byte, 32))
	f.Add(uint8(8), "2026-12-09T11:00:00.0Z", []byte{}, uint8(3), make([]byte, 64))
	f.Add(uint8(9), "", sig[:10], uint8(4), []byte(pub[:31]))

	f.Fuzz(func(t *testing.T, field uint8, value string, sigMut []byte, mode uint8, keyBytes []byte) {
		s := orig
		setField(&s, int(field%11), value)
		sg := append([]byte(nil), sig...)
		for i, b := range sigMut {
			sg[i%len(sg)] ^= b
		}
		switch mode % 5 {
		case 1:
			sg = sg[:len(sigMut)%len(sg)]
		case 2:
			sg = append(sg, sigMut...)
		}
		key := pub
		if mode%3 == 2 {
			key = ed25519.PublicKey(keyBytes) // arbitrary length: must not panic
		}
		approvers := []Approver{{ID: "ayse", Keys: []Key{{ID: "k1", Public: key}}, PlatformIDs: []string{value}}}
		att := Attested{PlatformID: value, ChangeID: s.ChangeID, GateID: s.GateID, Decision: s.Decision,
			SubjectDigest: s.SubjectDigest, PolicyDigest: s.PolicyDigest, IssuedAt: s.IssuedAt, Reason: s.Reason, Ref: "att"}

		v, r := Verify(approvers, "chg-0001", now, []Signed{{Statement: s, Signature: sg, Ref: "a"}}, []Attested{att})
		for _, x := range v {
			if x.Source != SourceSigned {
				continue
			}
			if s != orig {
				t.Fatalf("mutated statement verified: %+v", s)
			}
			if string(key) != string(pub) {
				t.Fatal("verified under a substituted key")
			}
		}
		for _, x := range r {
			if x.Code == "" {
				t.Fatal("rejection without a code")
			}
		}
		if len(v)+len(r) == 0 {
			t.Fatal("inputs vanished from the output")
		}
	})
}
