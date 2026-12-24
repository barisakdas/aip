package authority

import (
	"testing"
	"time"
)

// F6: VerifyMaxAge refuses a signed window longer than the maximum and an attestation older than it.
func TestVerifyMaxAge(t *testing.T) {
	f := newFixture(t)
	day := 24 * time.Hour
	code := func(maxAge time.Duration, s []Signed, a []Attested) string {
		t.Helper()
		v, r := VerifyMaxAge(f.approvers, "chg-0001", f.now, maxAge, s, a)
		if len(v)+len(r) != 1 {
			t.Fatalf("want one outcome, got %v %v", v, r)
		}
		if len(r) == 1 {
			return r[0].Code
		}
		return ""
	}
	week := sign(t, f.ayse, baseStatement(), "a") // 7-day window
	if c := code(7*day, []Signed{week}, nil); c != "" {
		t.Fatalf("exactly the maximum must count: %s", c)
	}
	if c := code(6*day, []Signed{week}, nil); c != CodeWindowTooLong {
		t.Fatalf("over-long window: %s", c)
	}
	if c := code(0, []Signed{week}, nil); c != "" {
		t.Fatalf("zero maxAge must not limit: %s", c)
	}
	// The window check runs after authentication: a bad signature stays AUTH-BAD-SIGNATURE.
	bad := week
	bad.Signature = append([]byte(nil), week.Signature...)
	bad.Signature[0] ^= 1
	if c := code(day, []Signed{bad}, nil); c != CodeBadSignature {
		t.Fatalf("bad signature: %s", c)
	}
	att := baseAttested()
	att.IssuedAt = "2026-11-01T00:00:00Z"
	if c := code(30*day, nil, []Attested{att}); c != CodeExpired {
		t.Fatalf("old attestation: %s", c)
	}
	if c := code(60*day, nil, []Attested{att}); c != "" {
		t.Fatalf("attestation within the maximum: %s", c)
	}
	if !WindowTooLong(baseStatement(), day) || WindowTooLong(baseStatement(), 7*day) || WindowTooLong(Statement{}, day) {
		t.Fatal("WindowTooLong")
	}
}
