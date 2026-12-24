package g1

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/barisakdas/aip/internal/authority"
	"github.com/barisakdas/aip/internal/govern"
	"github.com/barisakdas/aip/internal/structural"
)

// Loader codes (G1 §5 step 1 and the loader's share of step 4). Every one of them stops evaluation.
// A finding names the document in Ref ("request", "policy", "policy-layer:<n>", "change", "subject",
// "checks", "attestations", "sign-request", "key", "deliverable:<stage>", "approvals"); Path carries a location
// inside it (a JSON pointer, followed by "#keyword" for SCHEMA-INVALID, or a structural location).
// No finding ever carries a file system path or an input value.
const (
	CodeFileMissing        = "IN-FILE-MISSING"
	CodeFileUnreadable     = "IN-FILE-UNREADABLE"
	CodeFileTooLarge       = "IN-FILE-TOO-LARGE"
	CodeFormatUnsupported  = "IN-FORMAT-UNSUPPORTED"
	CodeVersionUnsupported = "SCHEMA-VERSION-UNSUPPORTED"
	CodeSchemaInvalid      = "SCHEMA-INVALID"
	CodeSchemaTimeout      = "SCHEMA-REGEX-TIMEOUT"
	CodeChangeAmbiguous    = "IN-CHANGE-AMBIGUOUS"
	CodeChangeIDMismatch   = "IN-CHANGE-ID-MISMATCH"
	CodeChangeOutsideRepo  = "IN-CHANGE-OUTSIDE-REPO"
	CodePolicyKeyInvalid   = "IN-POLICY-KEY-INVALID"
	CodePolicyPathInvalid  = "IN-POLICY-PATH-INVALID"
	CodeApprovalsLimit     = "IN-APPROVALS-LIMIT"
	CodeNowInvalid         = "IN-NOW-INVALID"
	// CodeChangeLocation: the change directory is not exactly .ai/changes/<changeId> under repoRoot.
	CodeChangeLocation = "IN-CHANGE-LOCATION"
	// CodePolicyUntrusted: in merge phase the policy file resolves inside repoRoot, the change's checkout.
	CodePolicyUntrusted = "IN-POLICY-UNTRUSTED"
	// CodeApprovalEntryInvalid: in merge phase an entry of the change's approvals/ directory is not a
	// regular, strictly parsed, schema-valid g1-approval-1 file of this change with a conforming name
	// (Ref names the entry, safely rendered). Unbound bytes there would reach the target branch unreviewed.
	CodeApprovalEntryInvalid = "APR-ENTRY-INVALID"
)

// Size limits. Documents follow D3 (65,536 bytes); the subject, which lists every changed path and every
// commit of the pull request, may hold 8 MiB; a change.json, which carries the event log, 1 MiB (a YAML
// change file stays within the D3 limit of internal/structural); a deliverable is hashed up to 16 MiB.
const (
	MaxDocument    = structural.MaxFile
	MaxSubject     = 8 << 20
	MaxChange      = 1 << 20
	MaxDeliverable = 16 << 20
	MaxApprovals   = 256
	// MaxApprovalFile bounds one approval file in merge phase (a signed g1-approval-1 is about 600 bytes).
	MaxApprovalFile = 4096
	maxDiagnostics  = 64
	changeFileStem  = "change"
	approvalsSubdir = "approvals"
)

// Loaded is a request read, validated and mapped to the govern model. Input is complete (approvals
// verified by internal/authority) only when Load returned no finding; otherwise it carries what was
// known when loading stopped (phase, change id, policy digest).
type Loaded struct {
	Input     govern.Input
	Approvers []authority.Approver // from the trusted policy only
	Now       time.Time
	changeDir string // the change directory on disk (gate event reads a deliverable beneath it)
	// The change file as read (name and exact bytes): the change commands rewrite that file and refuse
	// when its bytes changed in the meantime.
	changeFile  string
	changeBytes []byte
	policyBytes []byte
}

type loader struct {
	fsys     FS
	findings []govern.Finding
}

func (l *loader) add(code, ref, path string) {
	l.findings = append(l.findings, govern.Finding{Code: code, Ref: ref, Path: path})
}

// resolve joins a request path to the directory of the file that named it, unless it is absolute.
func resolve(dir, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(dir, filepath.FromSlash(p))
}

func (l *loader) fileError(ref string, err error) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		l.add(CodeFileMissing, ref, "")
	case errors.Is(err, ErrTooLarge):
		l.add(CodeFileTooLarge, ref, "")
	default:
		l.add(CodeFileUnreadable, ref, "")
	}
}

// decode parses bytes by file extension: .json with the strict parser, .yaml/.yml with the
// internal/structural safe subset. It returns nil after recording a finding.
func (l *loader) decode(ref, name string, data []byte) (map[string]any, error) {
	var v any
	switch strings.ToLower(filepath.Ext(name)) {
	case ".json":
		var code string
		if v, code = decodeStrict(data); code != "" {
			l.add(code, ref, "")
			return nil, nil
		}
	case ".yaml", ".yml":
		inst, _, err := structural.LoadArtifact(data, structural.FormYAML)
		if err != nil {
			var rej *structural.Reject
			if errors.As(err, &rej) {
				l.add(rej.Code, ref, rej.Where)
				return nil, nil
			}
			return nil, err
		}
		v = inst
	default:
		l.add(CodeFormatUnsupported, ref, "")
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		l.add(CodeSchemaInvalid, ref, "#type")
		return nil, nil
	}
	return m, nil
}

// validate checks the exact schemaVersion token and the candidate schema. It records findings and
// reports whether the instance is valid.
func (l *loader) validate(ref, token string, m map[string]any) (bool, error) {
	if v, _ := m["schemaVersion"].(string); v != token {
		l.add(CodeVersionUnsupported, ref, "/schemaVersion")
		return false, nil
	}
	diags, err := Validate(token, m)
	if errors.Is(err, ErrRegexTimeout) {
		l.add(CodeSchemaTimeout, ref, "")
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for i, d := range diags {
		if i == maxDiagnostics {
			break
		}
		l.add(CodeSchemaInvalid, ref, d.InstancePath+"#"+d.Keyword)
	}
	return len(diags) == 0, nil
}

// readDoc reads, decodes and validates one document. It returns the raw bytes and the instance, or
// nil instance after recording findings.
func (l *loader) readDoc(ref, path, token string, limit int64) ([]byte, map[string]any, error) {
	data, err := l.fsys.ReadFile(path, limit)
	if err != nil {
		l.fileError(ref, err)
		return nil, nil, nil
	}
	m, err := l.decode(ref, path, data)
	if m == nil || err != nil {
		return nil, nil, err
	}
	ok, err := l.validate(ref, token, m)
	if !ok || err != nil {
		return nil, nil, err
	}
	return data, m, nil
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// sortFindings orders findings by code, ref, gate, stage, path and detail and drops duplicates.
func sortFindings(in []govern.Finding) []govern.Finding {
	out := append([]govern.Finding{}, in...)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		for _, p := range [][2]string{{a.Code, b.Code}, {a.Ref, b.Ref}, {a.GateID, b.GateID}, {a.Stage, b.Stage}, {a.Path, b.Path}, {a.Detail, b.Detail}} {
			if p[0] != p[1] {
				return p[0] < p[1]
			}
		}
		return false
	})
	dedup := out[:0]
	for i, f := range out {
		if i == 0 || f != out[i-1] {
			dedup = append(dedup, f)
		}
	}
	return dedup
}

// Load reads one g1-request-1 file and everything it names (§2.5), in the order of §5 step 1: on any
// parse or schema failure it returns the findings and maps nothing further. In merge phase every entry
// of the change's approvals/ directory must be a valid approval file of this change (APR-ENTRY-INVALID
// otherwise); in design phase an approval file that fails is not fatal: it becomes an
// AUTH-MALFORMED-FIELD rejection and does not count. The error is
// non-nil only for an internal failure (for example the embedded catalog).
func Load(requestPath string, fsys FS) (*Loaded, []govern.Finding, error) {
	l := &loader{fsys: fsys}
	_, req, err := l.readDoc("request", requestPath, "g1-request-1", MaxDocument)
	if err != nil {
		return nil, nil, err
	}
	if req == nil {
		return &Loaded{}, sortFindings(l.findings), nil
	}
	return l.load(filepath.Dir(requestPath), req)
}

// loadMemory loads a g1-request-1 built in memory by the change commands (§8.1): it is validated against
// the same schema as a request file, and its relative paths resolve against the current directory.
func loadMemory(req map[string]any, fsys FS) (*Loaded, []govern.Finding, error) {
	l := &loader{fsys: fsys}
	ok, err := l.validate("request", "g1-request-1", req)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return &Loaded{}, sortFindings(l.findings), nil
	}
	return l.load(".", req)
}

// load is Load after the request document: dir is where its relative paths resolve.
func (l *loader) load(dir string, req map[string]any) (*Loaded, []govern.Finding, error) {
	fsys := l.fsys
	out := &Loaded{}
	stop := func() (*Loaded, []govern.Finding, error) { return out, sortFindings(l.findings), nil }
	phase := govern.Phase(str(req, "phase"))
	out.Input.Phase = phase
	now, err := authority.ParseTime(str(req, "now"))
	if err != nil {
		l.add(CodeNowInvalid, "request", "/now")
	}
	out.Now = now
	out.Input.Now = now

	policyFile := resolve(dir, str(req, "policy"))
	policyBytes, policyDoc, err := l.readDoc("policy", policyFile, "g1-policy-1", MaxDocument)
	if err != nil {
		return nil, nil, err
	}
	if policyDoc != nil {
		out.Input.PolicyDigest = sha(policyBytes)
		out.policyBytes = policyBytes
	}
	// Parent policy layers (§2.6), most general first: schema-valid g1-policy-1 documents, compared with
	// the effective policy by govern.CheckLayers and bound by the final gate; never evaluated themselves.
	type layer struct {
		file string
		data []byte
		doc  map[string]any
	}
	var layers []layer
	for i, p := range strs(req, "parentPolicies") {
		file := resolve(dir, p)
		data, doc, err := l.readDoc(layerRef(i), file, "g1-policy-1", MaxDocument)
		if err != nil {
			return nil, nil, err
		}
		layers = append(layers, layer{file: file, data: data, doc: doc})
	}

	changeDir := resolve(dir, str(req, "change"))
	out.changeDir = changeDir
	changeDoc, err := l.readChange(changeDir, out)
	if err != nil {
		return nil, nil, err
	}
	if changeDoc != nil {
		out.Input.Change = mapChange(changeDoc)
	}

	var subjectDoc, checksDoc, attDoc map[string]any
	if p := str(req, "subject"); p != "" {
		if _, subjectDoc, err = l.readDoc("subject", resolve(dir, p), "g1-subject-1", MaxSubject); err != nil {
			return nil, nil, err
		}
	}
	if p := str(req, "checks"); p != "" {
		if _, checksDoc, err = l.readDoc("checks", resolve(dir, p), "g1-checks-1", MaxDocument); err != nil {
			return nil, nil, err
		}
	}
	if p := str(req, "attestations"); p != "" {
		if _, attDoc, err = l.readDoc("attestations", resolve(dir, p), "g1-attestations-1", MaxDocument); err != nil {
			return nil, nil, err
		}
	}
	if len(l.findings) > 0 {
		return stop()
	}

	policy, approvers := l.mapPolicy("policy", policyDoc)
	out.Input.Policy = policy
	out.Approvers = approvers
	for i, ly := range layers {
		parent, _ := l.mapPolicy(layerRef(i), ly.doc)
		out.Input.Parents = append(out.Input.Parents, govern.ParentPolicy{Policy: parent, SHA256: sha(ly.data)})
	}
	out.Input.PolicyPath = str(req, "policyPath")
	if out.Input.PolicyPath == "" { // design phase only (the schema requires it in merge phase)
		out.Input.PolicyPath = filepath.Base(policyFile)
		if !confinedRel(out.Input.PolicyPath) {
			l.add(CodePolicyPathInvalid, "request", "/policyPath")
		}
	}
	if subjectDoc != nil {
		out.Input.Subject = mapSubject(subjectDoc)
	}
	if checksDoc != nil {
		out.Input.Checks = mapChecks(checksDoc)
	}

	// The change directory is named after the change and is exactly .ai/changes/<changeId> under repoRoot,
	// in both phases (§2.5); in merge phase leaving repoRoot is IN-CHANGE-OUTSIDE-REPO (§5 step 4).
	changeID := out.Input.Change.ChangeID
	repoRoot := resolve(dir, str(req, "repoRoot"))
	rel, inside := l.inside(repoRoot, changeDir)
	switch {
	case filepath.Base(filepath.Clean(changeDir)) != changeID:
		l.add(CodeChangeIDMismatch, "change", "/changeId")
	case !inside && phase == govern.PhaseMerge:
		l.add(CodeChangeOutsideRepo, "change", "")
	case !inside || rel != govern.ChangeDirOf(changeID):
		l.add(CodeChangeLocation, "change", "")
	case phase == govern.PhaseMerge:
		out.Input.ChangeDir = rel
	}
	// The trusted policy must come from outside the change's checkout (merge phase).
	if phase == govern.PhaseMerge && l.within(repoRoot, policyFile) {
		l.add(CodePolicyUntrusted, "request", "/policy")
	}
	for i, ly := range layers {
		if phase == govern.PhaseMerge && l.within(repoRoot, ly.file) {
			l.add(CodePolicyUntrusted, "request", fmt.Sprintf("/parentPolicies/%d", i))
		}
	}
	if len(l.findings) > 0 { // a misplaced change or an untrusted policy: read nothing further
		return stop()
	}

	out.Input.Deliverables = map[string]govern.FileState{}
	for _, st := range out.Input.Change.Stages {
		data, err := fsys.ReadFileBeneath(changeDir, st.Deliverable.Path, MaxDeliverable)
		switch {
		case err == nil:
			out.Input.Deliverables[st.Stage] = govern.FileState{Exists: true, SHA256: sha(data)}
		case errors.Is(err, ErrTooLarge):
			l.add(CodeFileTooLarge, "deliverable:"+st.Stage, "")
		default: // absent, a link, or a path that would leave the change directory
			out.Input.Deliverables[st.Stage] = govern.FileState{}
		}
	}
	out.Input.Adapters = map[string]govern.FileState{}
	for _, a := range policy.Adapters {
		out.Input.Adapters[a.Path] = adapterState(fsys, repoRoot, a.Path)
	}
	// The policy file of the head at the policy's own path, hashed only (never parsed): the adapters of a
	// pull request that changes the policy must carry its digest (§5 step 9). Unreadable (a link, too
	// large) fails closed: no adapter digest equals "".
	if phase == govern.PhaseMerge {
		data, err := fsys.ReadFileBeneath(repoRoot, out.Input.PolicyPath, MaxDocument)
		switch {
		case err == nil:
			out.Input.HeadPolicy = govern.FileState{Exists: true, SHA256: sha(data)}
		case errors.Is(err, fs.ErrNotExist):
		default:
			out.Input.HeadPolicy = govern.FileState{Exists: true}
		}
	}

	signed, rejected := l.readApprovals(changeDir, changeID, phase == govern.PhaseMerge)
	if len(l.findings) > 0 {
		return stop()
	}
	var attested []authority.Attested
	if attDoc != nil {
		for i, e := range objs(attDoc, "entries") {
			attested = append(attested, authority.Attested{
				PlatformID: str(e, "platformId"), ChangeID: str(e, "changeId"), GateID: str(e, "gateId"),
				Decision: str(e, "decision"), SubjectDigest: str(e, "subjectDigest"),
				PolicyDigest: str(e, "policyDigest"), IssuedAt: str(e, "issuedAt"), Reason: str(e, "reason"),
				Ref: fmt.Sprintf("attestations/%d", i),
			})
		}
	}
	maxAge := time.Duration(policy.MaxApprovalAgeDays()) * 24 * time.Hour
	verified, rejections := authority.VerifyMaxAge(approvers, changeID, now, maxAge, signed, attested)
	for _, v := range verified {
		out.Input.Approvals = append(out.Input.Approvals, govern.Approval{
			ApproverID: v.ApproverID, GateID: v.GateID, Decision: v.Decision, SubjectDigest: v.SubjectDigest,
			PolicyDigest: v.PolicyDigest, Source: v.Source, Ref: v.Ref,
		})
	}
	for _, r := range rejections {
		rejected = append(rejected, govern.Finding{Code: r.Code, GateID: r.GateID, Ref: r.Ref})
	}
	out.Input.Rejected = sortFindings(rejected)
	return out, nil, nil
}

// readChange reads <change>/change.yaml, change.yml or change.json; exactly one must exist. The file name
// and bytes are kept in out for the change commands.
func (l *loader) readChange(changeDir string, out *Loaded) (map[string]any, error) {
	fi, err := l.fsys.Lstat(changeDir)
	if err != nil {
		l.fileError("change", err)
		return nil, nil
	}
	if isLink(fi.Mode()) || !fi.IsDir() {
		l.add(CodeFileUnreadable, "change", "")
		return nil, nil
	}
	var found []string
	var data []byte
	for _, ext := range []string{".yaml", ".yml", ".json"} {
		name := changeFileStem + ext
		b, err := l.fsys.ReadFileBeneath(changeDir, name, MaxChange)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		found = append(found, name)
		if err != nil {
			l.fileError("change", err)
			return nil, nil
		}
		data = b
	}
	switch len(found) {
	case 0:
		l.add(CodeFileMissing, "change", "")
		return nil, nil
	case 1:
	default:
		l.add(CodeChangeAmbiguous, "change", "")
		return nil, nil
	}
	out.changeFile, out.changeBytes = found[0], data
	return l.decodeChange(found[0], data)
}

// decodeChange parses and validates change file bytes (by the extension of name).
func (l *loader) decodeChange(name string, data []byte) (map[string]any, error) {
	m, err := l.decode("change", name, data)
	if m == nil || err != nil {
		return nil, err
	}
	ok, err := l.validate("change", "g1-change-1", m)
	if !ok || err != nil {
		return nil, err
	}
	return m, nil
}

// inside reports whether changeDir lies strictly inside repoRoot, both with every link resolved, and
// returns its repository-relative POSIX path.
func (l *loader) inside(repoRoot, changeDir string) (string, bool) {
	root, err1 := l.fsys.RealPath(repoRoot)
	change, err2 := l.fsys.RealPath(changeDir)
	if err1 != nil || err2 != nil {
		return "", false
	}
	rel, err := filepath.Rel(root, change)
	if err != nil || rel == "." || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	rel = filepath.ToSlash(rel)
	return rel, confinedRel(rel)
}

// within reports whether path, with every link resolved, lies beneath dir. An unresolvable path is not
// within (the caller has already read the file, so it exists).
func (l *loader) within(dir, path string) bool {
	root, err1 := l.fsys.RealPath(dir)
	real, err2 := l.fsys.RealPath(path)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(root, real)
	return err == nil && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// approvalName is the only file name accepted in approvals/ in merge phase.
var approvalName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}\.json$`)

// safeName renders a directory entry name for a finding: bytes outside [A-Za-z0-9._-] are percent-encoded
// and the result is cut at 128 characters, so no control character or separator reaches the output.
func safeName(name string) string {
	var b strings.Builder
	for i := 0; i < len(name) && b.Len() < 128; i++ {
		c := name[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// readApprovals reads the change's approvals/ directory; an absent directory means no approvals.
//
// In merge phase (strict) every entry must be a regular file named like `<id>.json`, at most
// MaxApprovalFile bytes, strictly parsed, schema-valid g1-approval-1 with this changeId; any other entry
// (subdirectory, other name or extension, link, oversize, malformed, other change) is APR-ENTRY-INVALID,
// which stops evaluation. In design phase only *.json files are read and a file that cannot be read,
// parsed or validated is a rejection (AUTH-MALFORMED-FIELD) that does not count.
func (l *loader) readApprovals(changeDir, changeID string, strict bool) ([]authority.Signed, []govern.Finding) {
	dir := filepath.Join(changeDir, approvalsSubdir)
	if _, err := l.fsys.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	entries, err := l.fsys.ReadDir(dir)
	if err != nil {
		l.add(CodeFileUnreadable, approvalsSubdir, "")
		return nil, nil
	}
	var picked []fs.DirEntry
	for _, e := range entries {
		if strict || strings.HasSuffix(e.Name(), ".json") {
			picked = append(picked, e)
		}
	}
	if len(picked) > MaxApprovals {
		l.add(CodeApprovalsLimit, approvalsSubdir, "")
		return nil, nil
	}
	limit := int64(MaxDocument)
	if strict {
		limit = MaxApprovalFile
	}
	var signed []authority.Signed
	var rejected []govern.Finding
	for _, e := range picked {
		name := e.Name()
		ref := approvalsSubdir + "/" + name
		malformed := func() { rejected = append(rejected, govern.Finding{Code: authority.CodeMalformedField, Ref: ref}) }
		if strict {
			ref = approvalsSubdir + "/" + safeName(name)
			invalid := func() { l.add(CodeApprovalEntryInvalid, ref, "") }
			if !approvalName.MatchString(name) || !e.Type().IsRegular() {
				invalid()
				continue
			}
			malformed = invalid
		}
		data, err := l.fsys.ReadFileBeneath(changeDir, approvalsSubdir+"/"+name, limit)
		if err != nil {
			malformed()
			continue
		}
		sub := &loader{fsys: l.fsys}
		m, err := sub.decode(ref, name, data)
		if m == nil || err != nil {
			malformed()
			continue
		}
		if ok, err := sub.validate(ref, authority.SchemaVersion, m); !ok || err != nil {
			malformed()
			continue
		}
		if strict && str(m, "changeId") != changeID {
			malformed()
			continue
		}
		sig, err := base64.StdEncoding.Strict().DecodeString(str(m, "signature"))
		if err != nil {
			malformed()
			continue
		}
		signed = append(signed, authority.Signed{Statement: statementOf(m), Signature: sig, Ref: ref})
	}
	return signed, rejected
}

func statementOf(m map[string]any) authority.Statement {
	return authority.Statement{
		SchemaVersion: str(m, "schemaVersion"), ChangeID: str(m, "changeId"), GateID: str(m, "gateId"),
		Decision: str(m, "decision"), SubjectDigest: str(m, "subjectDigest"), PolicyDigest: str(m, "policyDigest"),
		ApproverID: str(m, "approverId"), KeyID: str(m, "keyId"), IssuedAt: str(m, "issuedAt"), ExpiresAt: str(m, "expiresAt"),
		Reason: str(m, "reason"),
	}
}

// layerRef names parent policy layer i (0-based, the order of parentPolicies) in findings.
func layerRef(i int) string { return fmt.Sprintf("policy-layer:%d", i) }

var digestLine = regexp.MustCompile(`^aip-policy-digest: ([0-9a-f]{64})$`)

// AdapterDigest returns the value of the first `aip-policy-digest: <64 hex>` line, "" without one. The
// line may stand alone, follow one or more "#" (a comment line), or sit inside an HTML comment on one
// line ("<!-- ... -->"). Surrounding blanks and a CR before LF are ignored.
func AdapterDigest(data []byte) string {
	for _, line := range strings.Split(string(data), "\n") {
		s := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		switch {
		case strings.HasPrefix(s, "<!--") && strings.HasSuffix(s, "-->"):
			s = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "<!--"), "-->"))
		case strings.HasPrefix(s, "#"):
			s = strings.TrimSpace(strings.TrimLeft(s, "#"))
		}
		if m := digestLine.FindStringSubmatch(s); m != nil {
			return m[1]
		}
	}
	return ""
}

// adapterState reads one adapter under repoRoot. Absent means Exists=false; present but unreadable
// (a link, too large, not a regular file) fails closed as a file without a digest line (ADP-STALE).
func adapterState(fsys FS, repoRoot, path string) govern.FileState {
	data, err := fsys.ReadFileBeneath(repoRoot, path, MaxDocument)
	if errors.Is(err, fs.ErrNotExist) {
		return govern.FileState{}
	}
	if err != nil {
		return govern.FileState{Exists: true}
	}
	return govern.FileState{Exists: true, SHA256: AdapterDigest(data)}
}
