package authority

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
)

func TestBytesGolden(t *testing.T) {
	s := Statement{
		SchemaVersion: "g1-approval-1", ChangeID: "chg-0001", GateID: "g-design", Decision: "approve",
		SubjectDigest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		PolicyDigest:  "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
		ApproverID:    "ayse", KeyID: "k1",
		IssuedAt: "2026-12-09T11:00:00Z", ExpiresAt: "2026-12-16T11:00:00Z", Reason: "Design matches the agreed scope",
	}
	want := "AIP-G1-APPROVAL\x00" +
		"g1-approval-1\n" +
		"chg-0001\n" +
		"g-design\n" +
		"approve\n" +
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n" +
		"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\n" +
		"ayse\n" +
		"k1\n" +
		"2026-12-09T11:00:00Z\n" +
		"2026-12-16T11:00:00Z\n" +
		"Design matches the agreed scope\n"
	if got := string(s.Bytes()); got != want {
		t.Fatalf("Bytes mismatch:\n got %q\nwant %q", got, want)
	}
	if s.Check() != "" {
		t.Fatalf("golden statement must be well formed: %s", s.Check())
	}
}

func TestCheckCodes(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Statement)
		code string
	}{
		{"ok", func(*Statement) {}, ""},
		{"reject decision ok", func(s *Statement) { s.Decision = "reject" }, ""},
		{"fractional time ok", func(s *Statement) { s.IssuedAt = "2026-12-09T11:00:00.5Z" }, ""},
		{"empty change", func(s *Statement) { s.ChangeID = "" }, CodeMalformedField},
		{"empty expires", func(s *Statement) { s.ExpiresAt = "" }, CodeMalformedField},
		{"newline", func(s *Statement) { s.GateID = "g\nx" }, CodeMalformedField},
		{"cr", func(s *Statement) { s.ApproverID = "ayse\r" }, CodeMalformedField},
		{"nul", func(s *Statement) { s.KeyID = "k1\x00" }, CodeMalformedField},
		{"del", func(s *Statement) { s.KeyID = "k1\x7f" }, CodeMalformedField},
		{"c1 control", func(s *Statement) { s.KeyID = "k1\u0085" }, CodeMalformedField},
		{"invalid utf8", func(s *Statement) { s.KeyID = "k\xff" }, CodeMalformedField},
		{"schema", func(s *Statement) { s.SchemaVersion = "g1-approval-2" }, CodeMalformedSchema},
		{"decision", func(s *Statement) { s.Decision = "Approve" }, CodeMalformedDecision},
		{"id upper", func(s *Statement) { s.ApproverID = "Ayse" }, CodeMalformedField},
		{"id too long", func(s *Statement) { s.GateID = strings.Repeat("g", 65) }, CodeMalformedField},
		{"digest upper", func(s *Statement) { s.SubjectDigest = strings.Repeat("A", 64) }, CodeMalformedField},
		{"digest short", func(s *Statement) { s.PolicyDigest = strings.Repeat("a", 63) }, CodeMalformedField},
		{"time offset", func(s *Statement) { s.IssuedAt = "2026-12-09T11:00:00+00:00" }, CodeMalformedTime},
		{"time lower z", func(s *Statement) { s.IssuedAt = "2026-12-09T11:00:00z" }, CodeMalformedTime},
		{"time no seconds", func(s *Statement) { s.ExpiresAt = "2026-12-16T11:00Z" }, CodeMalformedTime},
		{"time month 13", func(s *Statement) { s.ExpiresAt = "2026-13-16T11:00:00Z" }, CodeMalformedTime},
		{"window equal", func(s *Statement) { s.ExpiresAt = s.IssuedAt }, CodeMalformedWindow},
		{"window reversed", func(s *Statement) { s.ExpiresAt = "2026-12-01T11:00:00Z" }, CodeMalformedWindow},
		{"reason unicode ok", func(s *Statement) { s.Reason = "Tasarım onaylandı: kapsam doğru" }, ""},
		{"reason 500 ok", func(s *Statement) { s.Reason = strings.Repeat("ü", MaxReason) }, ""},
		{"reason empty", func(s *Statement) { s.Reason = "" }, CodeMalformedField},
		{"reason too long", func(s *Statement) { s.Reason = strings.Repeat("a", MaxReason+1) }, CodeMalformedField},
		{"reason newline", func(s *Statement) { s.Reason = "ok\nexpiresAt" }, CodeMalformedField},
		{"reason tab", func(s *Statement) { s.Reason = "ok\tfine" }, CodeMalformedField},
		{"reason c1", func(s *Statement) { s.Reason = "ok\u009b" }, CodeMalformedField},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := baseStatement()
			c.mut(&s)
			if got := s.Check(); got != c.code {
				t.Fatalf("Check = %q, want %q", got, c.code)
			}
		})
	}
}

// Two different statements with embedded newlines share one byte string;
// both must be refused by Check, Sign and Verify.
func TestInjectionCollisionRefused(t *testing.T) {
	f := newFixture(t)
	s1, s2 := baseStatement(), baseStatement()
	s1.ChangeID, s1.GateID = "chg-0001\ng-design", "x"
	s2.ChangeID, s2.GateID = "chg-0001", "g-design\nx"
	if !bytes.Equal(s1.Bytes(), s2.Bytes()) {
		t.Fatal("test premise: crafted statements should collide")
	}
	for _, s := range []Statement{s1, s2} {
		if s.Check() != CodeMalformedField {
			t.Fatalf("Check = %q", s.Check())
		}
		if _, err := Sign(f.ayse, s); err == nil {
			t.Fatal("Sign accepted an injected field")
		}
		sig := ed25519.Sign(f.ayse, s.Bytes())
		if _, code := one(t, f, f.now, []Signed{{Statement: s, Signature: sig}}, nil); code != CodeMalformedField {
			t.Fatalf("Verify code = %q", code)
		}
	}
}

// decode is the inverse of Bytes on accepted statements. If decode(Bytes(s))
// == s for every accepted s, no two distinct accepted statements share bytes.
func decode(b []byte) (Statement, bool) {
	if !bytes.HasPrefix(b, []byte(domain)) {
		return Statement{}, false
	}
	p := strings.Split(string(b[len(domain):]), "\n")
	if len(p) != 12 || p[11] != "" {
		return Statement{}, false
	}
	return Statement{p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9], p[10]}, true
}

func TestBytesInjectiveOnAccepted(t *testing.T) {
	cands := []string{"", "a", "b", "\n", "a\nb", "a\x00", "\x00", "approve", "reject", "g1-approval-1",
		"chg-0001", "g-design", "ayse", "k1", subjectA, policyA, tIssued, tExpires, "2026-12-20T00:00:00Z",
		"a\n" + subjectA, subjectA + "\n", "Design reviewed", "ok\nk1", "Design reviewed\n"}
	seen := map[string]Statement{}
	accepted := 0
	// Vary two fields at a time over the candidate list.
	for i := 0; i < 11; i++ {
		for j := i + 1; j < 11; j++ {
			for _, ci := range cands {
				for _, cj := range cands {
					s := baseStatement()
					setField(&s, i, ci)
					setField(&s, j, cj)
					if s.Check() != "" {
						continue
					}
					accepted++
					b := s.Bytes()
					d, ok := decode(b)
					if !ok || d != s {
						t.Fatalf("accepted statement does not round-trip: %q", b)
					}
					if prev, dup := seen[string(b)]; dup && prev != s {
						t.Fatalf("collision: %+v vs %+v", prev, s)
					}
					seen[string(b)] = s
				}
			}
		}
	}
	if accepted < 20 {
		t.Fatalf("too few accepted statements exercised: %d", accepted)
	}
}

func setField(s *Statement, i int, v string) {
	p := []*string{&s.SchemaVersion, &s.ChangeID, &s.GateID, &s.Decision, &s.SubjectDigest,
		&s.PolicyDigest, &s.ApproverID, &s.KeyID, &s.IssuedAt, &s.ExpiresAt, &s.Reason}
	*p[i] = v
}

func TestSignRefusals(t *testing.T) {
	_, priv := newKey(t)
	bad := baseStatement()
	bad.Decision = "maybe"
	if _, err := Sign(priv, bad); err == nil || !strings.Contains(err.Error(), CodeMalformedDecision) {
		t.Fatalf("err = %v", err)
	}
	if _, err := Sign(priv[:10], baseStatement()); err == nil {
		t.Fatal("short private key accepted")
	}
	if _, err := Sign(nil, baseStatement()); err == nil {
		t.Fatal("nil private key accepted")
	}
	tampered := append(ed25519.PrivateKey(nil), priv...)
	tampered[40] ^= 1 // public half no longer matches the seed
	_, err := Sign(tampered, baseStatement())
	if err == nil {
		t.Fatal("inconsistent private key accepted")
	}
	if strings.Contains(err.Error(), string(priv.Seed())) {
		t.Fatal("error leaks key material")
	}
}

func TestParseTime(t *testing.T) {
	for _, ok := range []string{"2026-12-09T11:00:00Z", "2026-12-09T11:00:00.123456789Z", "2024-02-29T23:59:59Z"} {
		if _, err := ParseTime(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "2026-12-09", "2026-12-09T11:00:00", "2026-12-09T11:00:00+01:00",
		"2026-12-09 11:00:00Z", "2026-12-09T11:00:60Z", "2025-02-29T00:00:00Z", "2026-12-09T11:00:00.Z",
		"2026-12-09T11:00:00.1234567890Z", " 2026-12-09T11:00:00Z", "2026-12-09T11:00:00Z\n", "２026-12-09T11:00:00Z"} {
		if _, err := ParseTime(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
