package authority

import (
	"crypto/ed25519"
	"sort"
	"strings"
	"time"
)

// Reason codes. §6 names the first six; the others cover malformed input and
// ambiguous trusted configuration, both of which fail closed.
const (
	CodeUnknownApprover = "AUTH-UNKNOWN-APPROVER"
	CodeUnknownKey      = "AUTH-UNKNOWN-KEY"
	CodeBadSignature    = "AUTH-BAD-SIGNATURE"
	CodeWrongChange     = "AUTH-WRONG-CHANGE"
	CodeNotYetValid     = "AUTH-NOT-YET-VALID"
	CodeExpired         = "AUTH-EXPIRED"
	// CodeWindowTooLong: a signed approval whose expiresAt - issuedAt exceeds the policy's maximum age.
	CodeWindowTooLong = "AUTH-WINDOW-TOO-LONG"

	CodeMalformedSchema   = "AUTH-MALFORMED-SCHEMA"
	CodeMalformedField    = "AUTH-MALFORMED-FIELD"
	CodeMalformedDecision = "AUTH-MALFORMED-DECISION"
	CodeMalformedTime     = "AUTH-MALFORMED-TIME"
	CodeMalformedWindow   = "AUTH-MALFORMED-WINDOW"
	CodeMalformedKey      = "AUTH-MALFORMED-KEY"

	CodeAmbiguousApprover = "AUTH-AMBIGUOUS-APPROVER"
	CodeAmbiguousKey      = "AUTH-AMBIGUOUS-KEY"
	CodeAmbiguousPlatform = "AUTH-AMBIGUOUS-PLATFORM"
)

const (
	SourceSigned   = "signed"
	SourceAttested = "attested"
)

// Key is one trusted Ed25519 public key of an approver.
type Key struct {
	ID     string
	Public ed25519.PublicKey
}

// Approver comes from the trusted policy only, never from the change.
type Approver struct {
	ID          string
	Roles       []string
	Keys        []Key
	PlatformIDs []string
}

// Signed is one approval document. Ref names its file, for findings.
type Signed struct {
	Statement
	Signature []byte
	Ref       string
}

// Attested is one entry of a caller-supplied attestations file. Reason is the reviewer's rationale,
// bound like the statement's (1..MaxReason characters, no control character).
type Attested struct {
	PlatformID, ChangeID, GateID, Decision, SubjectDigest, PolicyDigest, IssuedAt, Reason, Ref string
}

// Verified is an approval whose identity, signature, change and window hold.
// Subject, policy, role and separation checks remain the caller's.
type Verified struct {
	ApproverID, GateID, Decision, SubjectDigest, PolicyDigest, Source, Ref string
}

// Rejection is an approval that does not count. GateID is empty when the
// claimed gate id is itself malformed.
type Rejection struct {
	Code, GateID, Ref string
}

type index struct {
	byID       map[string][]int
	byPlatform map[string][]int
}

// PlatformIdentityKey compares GitHub logins without case. Other providers
// retain their configured namespace and account spelling.
func PlatformIdentityKey(id string) string {
	if provider, _, ok := strings.Cut(id, ":"); ok && strings.EqualFold(provider, "github") {
		return strings.ToLower(id)
	}
	return id
}

func newIndex(approvers []Approver) index {
	ix := index{byID: map[string][]int{}, byPlatform: map[string][]int{}}
	for i, a := range approvers {
		ix.byID[a.ID] = append(ix.byID[a.ID], i)
		seen := map[string]bool{}
		for _, p := range a.PlatformIDs {
			p = PlatformIdentityKey(p)
			if !seen[p] {
				seen[p] = true
				ix.byPlatform[p] = append(ix.byPlatform[p], i)
			}
		}
	}
	return ix
}

// Verify checks every approval against the trusted approvers. Each input
// yields exactly one Verified or one Rejection (first failing rule), before
// duplicates collapse. Output is sorted and independent of input order. It
// applies no maximum approval lifetime; see VerifyMaxAge.
func Verify(approvers []Approver, changeID string, now time.Time, signed []Signed, attested []Attested) ([]Verified, []Rejection) {
	return VerifyMaxAge(approvers, changeID, now, 0, signed, attested)
}

// WindowTooLong reports a statement whose validity window (expiresAt -
// issuedAt) exceeds maxAge. A zero maxAge never limits; a malformed window is
// Check's concern and reports false here.
func WindowTooLong(s Statement, maxAge time.Duration) bool {
	issued, expires, code := s.window()
	return maxAge > 0 && code == "" && expires.Sub(issued) > maxAge
}

// VerifyMaxAge is Verify with a maximum approval lifetime (maxAge > 0): a
// signed approval whose window is longer does not count (AUTH-WINDOW-TOO-LONG)
// and an attested approval issued longer ago than maxAge at now has expired
// (AUTH-EXPIRED).
func VerifyMaxAge(approvers []Approver, changeID string, now time.Time, maxAge time.Duration, signed []Signed, attested []Attested) ([]Verified, []Rejection) {
	ix := newIndex(approvers)
	var ok []Verified
	var rej []Rejection
	for _, s := range signed {
		if code := verifySigned(approvers, ix, changeID, now, maxAge, s); code != "" {
			rej = append(rej, Rejection{Code: code, GateID: safeID(s.GateID), Ref: s.Ref})
			continue
		}
		ok = append(ok, Verified{ApproverID: s.ApproverID, GateID: s.GateID, Decision: s.Decision,
			SubjectDigest: s.SubjectDigest, PolicyDigest: s.PolicyDigest, Source: SourceSigned, Ref: s.Ref})
	}
	for _, a := range attested {
		id, code := verifyAttested(approvers, ix, changeID, now, maxAge, a)
		if code != "" {
			rej = append(rej, Rejection{Code: code, GateID: safeID(a.GateID), Ref: a.Ref})
			continue
		}
		ok = append(ok, Verified{ApproverID: id, GateID: a.GateID, Decision: a.Decision,
			SubjectDigest: a.SubjectDigest, PolicyDigest: a.PolicyDigest, Source: SourceAttested, Ref: a.Ref})
	}
	return collapse(ok), sortRejections(rej)
}

// verifySigned authenticates before it interprets: no change or window code
// is reported for a statement whose signature has not verified.
func verifySigned(approvers []Approver, ix index, changeID string, now time.Time, maxAge time.Duration, s Signed) string {
	if code := s.Check(); code != "" {
		return code
	}
	idx := ix.byID[s.ApproverID]
	switch {
	case len(idx) == 0:
		return CodeUnknownApprover
	case len(idx) > 1:
		return CodeAmbiguousApprover
	}
	var keys []Key
	for _, k := range approvers[idx[0]].Keys {
		if k.ID == s.KeyID {
			keys = append(keys, k)
		}
	}
	switch {
	case len(keys) == 0:
		return CodeUnknownKey
	case len(keys) > 1:
		return CodeAmbiguousKey
	case len(keys[0].Public) != ed25519.PublicKeySize:
		return CodeMalformedKey // ed25519.Verify panics on a bad key length
	case SmallOrder(keys[0].Public):
		return CodeMalformedKey // ed25519.Verify accepts forgeries under it; no private key matches it
	}
	if len(s.Signature) != ed25519.SignatureSize || !ed25519.Verify(keys[0].Public, s.Bytes(), s.Signature) {
		return CodeBadSignature
	}
	if s.ChangeID != changeID {
		return CodeWrongChange
	}
	if WindowTooLong(s.Statement, maxAge) {
		return CodeWindowTooLong
	}
	issued, expires, _ := s.window()
	if now.Before(issued) {
		return CodeNotYetValid
	}
	if !now.Before(expires) {
		return CodeExpired
	}
	return ""
}

func verifyAttested(approvers []Approver, ix index, changeID string, now time.Time, maxAge time.Duration, a Attested) (string, string) {
	for _, v := range []string{a.PlatformID, a.ChangeID, a.GateID, a.Decision, a.SubjectDigest, a.PolicyDigest, a.IssuedAt} {
		if !plain(v) {
			return "", CodeMalformedField
		}
	}
	if !validDecision(a.Decision) {
		return "", CodeMalformedDecision
	}
	if !idPattern.MatchString(a.ChangeID) || !idPattern.MatchString(a.GateID) ||
		!digestPattern.MatchString(a.SubjectDigest) || !digestPattern.MatchString(a.PolicyDigest) || !validReason(a.Reason) {
		return "", CodeMalformedField
	}
	issued, err := ParseTime(a.IssuedAt)
	if err != nil {
		return "", CodeMalformedTime
	}
	idx := ix.byPlatform[PlatformIdentityKey(a.PlatformID)]
	switch {
	case len(idx) == 0:
		return "", CodeUnknownApprover
	case len(idx) > 1:
		return "", CodeAmbiguousPlatform
	}
	id := approvers[idx[0]].ID
	if len(ix.byID[id]) != 1 || !idPattern.MatchString(id) {
		return "", CodeAmbiguousApprover
	}
	if a.ChangeID != changeID {
		return "", CodeWrongChange
	}
	if now.Before(issued) {
		return "", CodeNotYetValid
	}
	if maxAge > 0 && now.Sub(issued) > maxAge {
		return "", CodeExpired
	}
	return id, ""
}

func safeID(v string) string {
	if idPattern.MatchString(v) {
		return v
	}
	return ""
}

// collapse sorts and removes identical proofs. Different references remain
// available to the gate for chronology checks; the gate counts distinct approvers.
func collapse(v []Verified) []Verified {
	sort.Slice(v, func(i, j int) bool { return lessVerified(v[i], v[j]) })
	out := v[:0]
	for _, x := range v {
		if len(out) > 0 && out[len(out)-1] == x {
			continue
		}
		out = append(out, x)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func lessVerified(a, b Verified) bool {
	for _, p := range [][2]string{{a.GateID, b.GateID}, {a.ApproverID, b.ApproverID}, {a.Decision, b.Decision},
		{a.SubjectDigest, b.SubjectDigest}, {a.PolicyDigest, b.PolicyDigest}, {a.Source, b.Source}, {a.Ref, b.Ref}} {
		if p[0] != p[1] {
			return p[0] < p[1]
		}
	}
	return false
}

func sortRejections(r []Rejection) []Rejection {
	sort.Slice(r, func(i, j int) bool {
		if r[i].GateID != r[j].GateID {
			return r[i].GateID < r[j].GateID
		}
		if r[i].Ref != r[j].Ref {
			return r[i].Ref < r[j].Ref
		}
		return r[i].Code < r[j].Code
	})
	out := r[:0]
	for i, x := range r {
		if i == 0 || x != out[len(out)-1] {
			out = append(out, x)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
