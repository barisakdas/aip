package g1

// A trusted key of small order (libsodium blocklist, 14 encodings) is refused at verification: a
// signature crypto/ed25519.Verify accepts under it is a forgery (no private key has such a public
// half), so every approval under it is the notice AUTH-MALFORMED-KEY and never counts.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/barisakdas/aip/internal/authority"
	"github.com/barisakdas/aip/internal/g1/g1test"
	"github.com/barisakdas/aip/internal/govern"
)

// The seven blocklist values of libsodium's ge25519_has_small_order, as in
// scripts/g1-hosted-preflight/retained-rejections.mjs, sign bit clear.
var smallOrderKeys = []struct{ hex, what string }{
	{"0000000000000000000000000000000000000000000000000000000000000000", "y=0, order 4, the template placeholder"},
	{"0100000000000000000000000000000000000000000000000000000000000000", "y=1, identity"},
	{"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", "order 8"},
	{"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", "order 8"},
	{"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "y=p-1, order 2"},
	{"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "y=p, non-canonical 0"},
	{"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "y=p+1, non-canonical 1"},
}

// forgeryR lists the canonical encodings of the eight points of small order. When A has small order,
// -[k]A is always one of them, so one of them is R for a signature with S = 0.
var forgeryR = []string{
	"0100000000000000000000000000000000000000000000000000000000000000",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0000000000000000000000000000000000000000000000000000000000000080",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
}

// forge searches, without any private key, for a signature with S = 0 that the standard-library check
// accepts for one gate under key. This is the same call internal/authority makes; any verifier binary
// would serve an attacker equally. Only the reason varies; it is signed and is chosen by whoever writes
// the approval file. forge returns the approval document and the number of reasons tried, or nil after
// maxTries.
func forge(t *testing.T, key []byte, gateID string, rep SubjectReport, digest string) ([]byte, int) {
	t.Helper()
	const maxTries = 256
	for n := 1; n <= maxTries; n++ {
		st := authority.Statement{SchemaVersion: authority.SchemaVersion, ChangeID: rep.ChangeID, GateID: gateID,
			Decision: authority.DecisionApprove, SubjectDigest: digest, PolicyDigest: rep.PolicyDigest, ApproverID: "ayse", KeyID: "k1",
			IssuedAt: "2026-12-09T11:00:00Z", ExpiresAt: "2026-12-16T11:00:00Z", Reason: fmt.Sprintf("Reviewed against the agreed scope %d", n)}
		for _, h := range forgeryR {
			r, err := hex.DecodeString(h)
			if err != nil {
				t.Fatal(err)
			}
			sig := append(r, make([]byte, 32)...)
			if !ed25519.Verify(key, st.Bytes(), sig) {
				continue
			}
			doc, err := (&Approval{SchemaVersion: st.SchemaVersion, ChangeID: st.ChangeID, GateID: st.GateID, Decision: st.Decision,
				SubjectDigest: st.SubjectDigest, PolicyDigest: st.PolicyDigest, ApproverID: st.ApproverID, KeyID: st.KeyID,
				IssuedAt: st.IssuedAt, ExpiresAt: st.ExpiresAt, Reason: st.Reason, Signature: base64.StdEncoding.EncodeToString(sig)}).Marshal()
			if err != nil {
				t.Fatal(err)
			}
			return doc, n
		}
	}
	return nil, maxTries
}

func TestSmallOrderApproverKeyRefused(t *testing.T) {
	for _, k := range smallOrderKeys {
		for _, signBit := range []bool{false, true} {
			raw, err := hex.DecodeString(k.hex)
			if err != nil {
				t.Fatal(err)
			}
			if signBit {
				raw[31] |= 0x80
			}
			name := hex.EncodeToString(raw[:2]) + "..." + hex.EncodeToString(raw[31:])
			t.Run(name, func(t *testing.T) {
				tr := g1test.New(t)
				pub := base64.StdEncoding.EncodeToString(raw)
				tr.Policy["approvers"].([]any)[0].(map[string]any)["keys"].([]any)[0].(map[string]any)["publicKey"] = pub
				req := tr.Write()
				rep, err := Subjects(req, OSFS{})
				// The policy still loads: the refusal is at verification.
				if err != nil || len(rep.Findings) != 0 {
					t.Fatalf("%s (%s): %v %s", name, k.what, err, dump(t, rep))
				}
				digests := map[string]string{}
				for _, g := range rep.Gates {
					digests[g.GateID] = g.SubjectDigest
				}
				for _, gate := range []string{"g-design", "g-review", "g-final"} {
					doc, n := forge(t, raw, gate, rep, digests[gate])
					if doc == nil {
						t.Fatalf("%s (%s): no forgery for %s in %d reasons", name, k.what, gate, n)
					}
					tr.AddApproval(gate+"-ayse.json", doc)
				}
				r := check(t, req)
				if r.Result != govern.ResultBlocked || len(r.Notices) != 3 {
					t.Fatalf("%s (%s): forged approvals were not refused: %s", name, k.what, dump(t, r))
				}
				for _, n := range r.Notices {
					if n.Code != authority.CodeMalformedKey {
						t.Fatalf("%s: notice %+v, want %s", name, n, authority.CodeMalformedKey)
					}
				}
				for _, g := range []string{"g-design", "g-review", "g-final"} {
					if !hasNotice(r, authority.CodeMalformedKey, "approvals/"+g+"-ayse.json") {
						t.Fatalf("%s: no %s notice for %s: %s", name, authority.CodeMalformedKey, g, dump(t, r))
					}
				}
			})
		}
	}
}
