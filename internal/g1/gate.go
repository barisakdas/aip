package g1

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/barisakdas/aip/internal/authority"
	"github.com/barisakdas/aip/internal/govern"
)

// Sign refusal codes (`aip approval sign`). None of them carries key material.
const (
	CodeSignApproverUnknown = "SIGN-APPROVER-UNKNOWN"
	CodeSignKeyUnknown      = "SIGN-KEY-UNKNOWN"
	CodeSignKeyUnreadable   = "SIGN-KEY-UNREADABLE"
	CodeSignKeyMismatch     = "SIGN-KEY-MISMATCH"
	CodeSignGateUnknown     = "SIGN-GATE-UNKNOWN"
	CodeSignDecisionInvalid = "SIGN-DECISION-INVALID"
	CodeSignStatement       = "SIGN-STATEMENT-INVALID"
)

// stopped is the §7 result of a request that failed loading: blocked, nothing evaluated.
func stopped(l *Loaded, fs []govern.Finding) govern.Result {
	r := govern.Result{
		Result: govern.ResultBlocked, Phase: l.Input.Phase, Coverage: govern.Coverage, Inputs: govern.Inputs,
		PolicyDigest: l.Input.PolicyDigest, PolicyLayers: []govern.PolicyLayer{}, Risk: govern.RiskResult{Paths: []govern.PathRisk{}},
		Gates: []govern.GateResult{}, Codes: []string{}, Findings: fs, Notices: []govern.Finding{},
	}
	if l.Input.Change != nil {
		r.ChangeID = l.Input.Change.ChangeID
	}
	seen := map[string]bool{}
	for _, f := range fs {
		if !seen[f.Code] {
			seen[f.Code] = true
			r.Codes = append(r.Codes, f.Code)
		}
	}
	return r
}

// Check loads one request and returns the §7 verdict (`aip gate check`).
func Check(requestPath string, fsys FS) (govern.Result, error) {
	l, fs, err := Load(requestPath, fsys)
	if err != nil {
		return govern.Result{}, err
	}
	return checkOf(l, fs), nil
}

// checkOf is the §7 verdict of a loaded request.
func checkOf(l *Loaded, fs []govern.Finding) govern.Result {
	if len(fs) > 0 {
		return stopped(l, fs)
	}
	return govern.Evaluate(l.Input)
}

// Statement holds the approval statement fields fixed by the subject; the approver adds decision,
// approverId, keyId, issuedAt, expiresAt and reason.
type Statement struct {
	SchemaVersion string `json:"schemaVersion"`
	ChangeID      string `json:"changeId"`
	GateID        string `json:"gateId"`
	SubjectDigest string `json:"subjectDigest"`
	PolicyDigest  string `json:"policyDigest"`
}

// SubjectGate is one approvable gate.
type SubjectGate struct {
	GateID        string    `json:"gateId"`
	Stage         string    `json:"stage,omitempty"`
	SubjectDigest string    `json:"subjectDigest"`
	Statement     Statement `json:"statement"`
}

// SubjectReport is the `aip gate subject` result. Findings name gates whose subject cannot be
// computed (a bound deliverable is missing) and every loading or policy finding. Brief is present
// whenever the request was evaluated (no loading, floor or layer finding).
type SubjectReport struct {
	Phase        govern.Phase         `json:"phase"`
	Coverage     string               `json:"coverage"`
	Inputs       string               `json:"inputs"`
	ChangeID     string               `json:"changeId"`
	PolicyDigest string               `json:"policyDigest"`
	PolicyLayers []govern.PolicyLayer `json:"policyLayers"`
	Gates        []SubjectGate        `json:"gates"`
	Brief        *Brief               `json:"brief,omitempty"`
	Findings     []govern.Finding     `json:"findings"`
}

// Subjects loads one request and lists every gate approvable in its phase with its subject digest,
// in the order of the §7 gate list (risk-override, stage gates, final gate), and the approval brief.
func Subjects(requestPath string, fsys FS) (SubjectReport, error) {
	l, fs, err := Load(requestPath, fsys)
	if err != nil {
		return SubjectReport{}, err
	}
	return subjectsOf(l, fs), nil
}

// subjectsOf is the `gate subject` report of a loaded request.
func subjectsOf(l *Loaded, fs []govern.Finding) SubjectReport {
	rep := SubjectReport{Phase: l.Input.Phase, Coverage: govern.Coverage, Inputs: govern.Inputs,
		PolicyDigest: l.Input.PolicyDigest, PolicyLayers: []govern.PolicyLayer{}, Gates: []SubjectGate{}, Findings: []govern.Finding{}}
	if l.Input.Change != nil {
		rep.ChangeID = l.Input.Change.ChangeID
	}
	if len(fs) > 0 {
		rep.Findings = fs
		return rep
	}
	rep.PolicyLayers = govern.Layers(l.Input)
	digests, bind := govern.SubjectDigests(l.Input)
	rep.Findings = append(rep.Findings, bind...)
	st := govern.StatusOf(l.Input)
	res := st.Result
	if len(res.Gates) > 0 { // evaluated: no input, floor or layer finding stopped it
		rep.Brief = buildBrief(l.Input, st)
	}
	for _, g := range res.Gates {
		d, ok := digests[g.GateID]
		if !ok {
			continue
		}
		rep.Gates = append(rep.Gates, SubjectGate{GateID: g.GateID, Stage: g.Stage, SubjectDigest: d, Statement: Statement{
			SchemaVersion: authority.SchemaVersion, ChangeID: rep.ChangeID, GateID: g.GateID, SubjectDigest: d, PolicyDigest: rep.PolicyDigest,
		}})
	}
	return rep
}

// Approval is a g1-approval-1 document in the field order of §2.3.
type Approval struct {
	SchemaVersion string `json:"schemaVersion"`
	ChangeID      string `json:"changeId"`
	GateID        string `json:"gateId"`
	Decision      string `json:"decision"`
	SubjectDigest string `json:"subjectDigest"`
	PolicyDigest  string `json:"policyDigest"`
	ApproverID    string `json:"approverId"`
	KeyID         string `json:"keyId"`
	IssuedAt      string `json:"issuedAt"`
	ExpiresAt     string `json:"expiresAt"`
	Reason        string `json:"reason"`
	Signature     string `json:"signature"`
}

// SignApproval reads one g1-sign-request-1 file, loads the request it names, and signs the statement
// for the named gate with the computed subject digest and the actual policy digest, using the PKCS#8
// Ed25519 key in keyFile (relative paths resolve against the sign request's directory). It refuses,
// with findings and no document, when the request does not load, the approver or key is not in the
// trusted policy, the gate is unknown or has no computable subject, the decision is invalid, or the
// key file's public half differs from the trusted key. Nothing it returns carries key material.
func SignApproval(signRequestPath string, fsys FS) (*Approval, []govern.Finding, error) {
	ld := &loader{fsys: fsys}
	_, sr, err := ld.readDoc("sign-request", signRequestPath, "g1-sign-request-1", MaxDocument)
	if err != nil {
		return nil, nil, err
	}
	if sr == nil {
		return nil, sortFindings(ld.findings), nil
	}
	dir := filepath.Dir(signRequestPath)
	l, fs, err := Load(resolve(dir, str(sr, "request")), fsys)
	if err != nil {
		return nil, nil, err
	}
	if len(fs) > 0 {
		return nil, fs, nil
	}
	refuse := func(code string) (*Approval, []govern.Finding, error) {
		return nil, []govern.Finding{{Code: code, Ref: "sign-request"}}, nil
	}
	gateID, decision := str(sr, "gateId"), str(sr, "decision")
	approverID, keyID := str(sr, "approverId"), str(sr, "keyId")
	if decision != authority.DecisionApprove && decision != authority.DecisionReject {
		return refuse(CodeSignDecisionInvalid)
	}
	var trusted ed25519.PublicKey
	known := false
	for _, a := range l.Approvers {
		if a.ID != approverID {
			continue
		}
		known = true
		for _, k := range a.Keys {
			if k.ID == keyID {
				trusted = k.Public
			}
		}
	}
	if !known {
		return refuse(CodeSignApproverUnknown)
	}
	if trusted == nil {
		return refuse(CodeSignKeyUnknown)
	}
	digests, bind := govern.SubjectDigests(l.Input)
	subject, ok := digests[gateID]
	if !ok {
		return nil, unboundGate(bind, govern.Finding{Code: CodeSignGateUnknown, GateID: gateID, Ref: "sign-request"}), nil
	}
	pemBytes, err := fsys.ReadFile(resolve(dir, str(sr, "keyFile")), MaxDocument)
	if err != nil {
		return nil, []govern.Finding{{Code: CodeSignKeyUnreadable, Ref: "key"}}, nil
	}
	priv, err := authority.ParsePrivateKeyPEM(pemBytes)
	if err != nil {
		return nil, []govern.Finding{{Code: CodeSignKeyUnreadable, Ref: "key"}}, nil
	}
	pub, _ := priv.Public().(ed25519.PublicKey)
	if !pub.Equal(trusted) {
		return nil, []govern.Finding{{Code: CodeSignKeyMismatch, Ref: "key"}}, nil
	}
	st := authority.Statement{
		SchemaVersion: authority.SchemaVersion, ChangeID: l.Input.Change.ChangeID, GateID: gateID, Decision: decision,
		SubjectDigest: subject, PolicyDigest: l.Input.PolicyDigest, ApproverID: approverID, KeyID: keyID,
		IssuedAt: str(sr, "issuedAt"), ExpiresAt: str(sr, "expiresAt"), Reason: str(sr, "reason"),
	}
	if code := st.Check(); code != "" {
		return nil, []govern.Finding{{Code: CodeSignStatement, Ref: "sign-request", Path: code}}, nil
	}
	// Never create a statement that the gate would refuse for its lifetime (approvalMaxAgeDays, §6).
	if authority.WindowTooLong(st, time.Duration(l.Input.Policy.MaxApprovalAgeDays())*24*time.Hour) {
		return nil, []govern.Finding{{Code: CodeSignStatement, Ref: "sign-request", Path: authority.CodeWindowTooLong}}, nil
	}
	sig, err := authority.Sign(priv, st)
	if err != nil {
		return refuse(CodeSignStatement)
	}
	return &Approval{
		SchemaVersion: st.SchemaVersion, ChangeID: st.ChangeID, GateID: st.GateID, Decision: st.Decision,
		SubjectDigest: st.SubjectDigest, PolicyDigest: st.PolicyDigest, ApproverID: st.ApproverID, KeyID: st.KeyID,
		IssuedAt: st.IssuedAt, ExpiresAt: st.ExpiresAt, Reason: st.Reason, Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil, nil
}

// Marshal returns the approval as one compact JSON line without a trailing newline.
func (a *Approval) Marshal() ([]byte, error) { return json.Marshal(a) }
