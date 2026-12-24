package authority

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

// Every blocklist value, with either sign bit, is small order and refused at verification even though
// ed25519.Verify accepts the forgery R = identity, S = 0 under the identity encodings.
func TestSmallOrderKeysRefused(t *testing.T) {
	for _, s := range smallOrder {
		for _, bit := range []byte{0, 0x80} {
			k := s
			k[31] |= bit
			if !SmallOrder(k[:]) {
				t.Fatalf("%x not detected", k)
			}
		}
	}
	if len(smallOrder) != 7 {
		t.Fatalf("blocklist has %d values", len(smallOrder))
	}
	f := newFixture(t)
	if SmallOrder(f.aysePub) || SmallOrder(f.bobPub) || SmallOrder(nil) || SmallOrder(make([]byte, 31)) {
		t.Fatal("false positive")
	}

	identity, _ := hex.DecodeString("0100000000000000000000000000000000000000000000000000000000000000")
	st := baseStatement()
	forged := append(append([]byte(nil), identity...), make([]byte, 32)...)
	if !ed25519.Verify(identity, st.Bytes(), forged) {
		t.Fatal("precondition: the standard library accepts the forgery")
	}
	approvers := []Approver{{ID: st.ApproverID, Keys: []Key{{ID: st.KeyID, Public: identity}}}}
	ok, rej := Verify(approvers, st.ChangeID, f.now, []Signed{{Statement: st, Signature: forged, Ref: "a.json"}}, nil)
	if len(ok) != 0 || len(rej) != 1 || rej[0].Code != CodeMalformedKey {
		t.Fatalf("ok %v rej %v", ok, rej)
	}
}
