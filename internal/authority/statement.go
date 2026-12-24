// Package authority is the single approval verifier of the G1 slice
// (protocol/governance/g1 §2.3, §6). It checks identity, signature, change
// binding and validity window. It is pure: no file, network, environment,
// subprocess or clock access; time is passed in. Gate roles, digests and
// separation of duties belong to internal/govern.
package authority

import (
	"crypto/ed25519"
	"errors"
	"regexp"
	"time"
	"unicode/utf8"
)

// SchemaVersion is the only accepted approval document version.
const SchemaVersion = "g1-approval-1"

// domain separates approval signatures from any other use of a key.
const domain = "AIP-G1-APPROVAL\x00"

const (
	DecisionApprove = "approve"
	DecisionReject  = "reject"
)

var (
	idPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	timePattern   = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)
)

// MaxReason is the maximum length of an approval reason in characters (code points).
const MaxReason = 500

// Statement is exactly the eleven signed fields of g1-approval-1.
type Statement struct {
	SchemaVersion, ChangeID, GateID, Decision, SubjectDigest, PolicyDigest, ApproverID, KeyID string
	// IssuedAt and ExpiresAt are the exact document strings; never re-format
	// them before signing or verifying.
	IssuedAt, ExpiresAt string
	// Reason is the approver's rationale (1..MaxReason characters, no control
	// character). It is signed, as the last value.
	Reason string
}

func (s Statement) values() [11]string {
	return [11]string{s.SchemaVersion, s.ChangeID, s.GateID, s.Decision, s.SubjectDigest,
		s.PolicyDigest, s.ApproverID, s.KeyID, s.IssuedAt, s.ExpiresAt, s.Reason}
}

// Bytes returns the exact signed message of §2.3. It is unambiguous only for
// a statement whose Check is empty; Sign and Verify enforce that.
func (s Statement) Bytes() []byte {
	b := make([]byte, 0, 512)
	b = append(b, domain...)
	for _, v := range s.values() {
		b = append(b, v...)
		b = append(b, '\n')
	}
	return b
}

// Check returns the first malformed-input reason code, or "" when the
// statement is well formed. Every field is pattern-bound, so no accepted
// value can contain '\n' or NUL: Bytes is injective on accepted statements.
func (s Statement) Check() string {
	for _, v := range s.values() {
		if !plain(v) {
			return CodeMalformedField
		}
	}
	if s.SchemaVersion != SchemaVersion {
		return CodeMalformedSchema
	}
	if !validDecision(s.Decision) {
		return CodeMalformedDecision
	}
	for _, v := range []string{s.ChangeID, s.GateID, s.ApproverID, s.KeyID} {
		if !idPattern.MatchString(v) {
			return CodeMalformedField
		}
	}
	if !digestPattern.MatchString(s.SubjectDigest) || !digestPattern.MatchString(s.PolicyDigest) || !validReason(s.Reason) {
		return CodeMalformedField
	}
	_, _, code := s.window()
	return code
}

func (s Statement) window() (issued, expires time.Time, code string) {
	issued, err1 := ParseTime(s.IssuedAt)
	expires, err2 := ParseTime(s.ExpiresAt)
	if err1 != nil || err2 != nil {
		return issued, expires, CodeMalformedTime
	}
	if !expires.After(issued) {
		return issued, expires, CodeMalformedWindow
	}
	return issued, expires, ""
}

// plain rejects empty values, invalid UTF-8 and every control character.
func plain(v string) bool {
	if v == "" || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return false
		}
	}
	return true
}

func validDecision(d string) bool { return d == DecisionApprove || d == DecisionReject }

// validReason is the reason scalar: plain (non-empty, no control character) and at most MaxReason
// characters.
func validReason(r string) bool { return plain(r) && utf8.RuneCountInString(r) <= MaxReason }

// Sign signs a well-formed statement. Errors never carry key material.
func Sign(priv ed25519.PrivateKey, s Statement) ([]byte, error) {
	if code := s.Check(); code != "" {
		return nil, errors.New("authority: statement not signable: " + code)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("authority: invalid ed25519 private key")
	}
	// A private key whose embedded public half does not match its seed would
	// produce signatures nobody can verify; refuse it.
	if !ed25519.NewKeyFromSeed(priv.Seed()).Equal(priv) {
		return nil, errors.New("authority: inconsistent ed25519 private key")
	}
	return ed25519.Sign(priv, s.Bytes()), nil
}

// ParseTime parses the spec's `time` scalar: RFC 3339 in UTC with 'Z'.
func ParseTime(s string) (time.Time, error) {
	if !timePattern.MatchString(s) {
		return time.Time{}, errors.New("authority: time is not RFC 3339 UTC with Z")
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, errors.New("authority: invalid time value")
	}
	return t, nil
}
