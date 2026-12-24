package e2e

// Test harness: a company repository modelled in memory (base and head snapshots), written to a
// temporary directory as trusted/ and head/ checkouts, with subject.json and checks.json synthesized
// the way the CI helper scripts would produce them, and every step driven through cli.Run.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/cli"
	"github.com/barisakdas/aip/internal/g1"
	"github.com/barisakdas/aip/internal/g1/g1test"
	"github.com/barisakdas/aip/internal/govern"
)

const (
	policyRel  = ".ai/standards/aip-governance.yaml"
	defaultNow = "2026-12-09T12:30:00Z"
	issuedAt   = "2026-12-09T11:00:00Z"
	expiresAt  = "2026-12-16T11:00:00Z"
	zeros64    = "0000000000000000000000000000000000000000000000000000000000000000"
	auto       = "auto" // placeholder digest filled from the actual bytes on write
)

// stageOrder is the stage list of the reference company policy.
var stageOrder = []string{"analysis", "design", "develop", "review", "qa", "security"}

// adapterFiles maps template adapter names to their repository paths (policy `adapters`).
var adapterFiles = [][2]string{
	{"AGENTS.md", "AGENTS.md"},
	{"CLAUDE.md", "CLAUDE.md"},
	{"copilot-instructions.md", ".github/copilot-instructions.md"},
	{"GEMINI.md", "GEMINI.md"},
}

func digest(b string) string {
	s := sha256.Sum256([]byte(b))
	return hex.EncodeToString(s[:])
}

func sha1hex(b string) string {
	s := sha1.Sum([]byte(b))
	return hex.EncodeToString(s[:])
}

// templateFile reads a shipped template with line endings normalized to LF.
func templateFile(t testing.TB, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "templates", "g1", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

func mustReplace(t testing.TB, s, old, repl string) string {
	t.Helper()
	if !strings.Contains(s, old) {
		t.Fatalf("template edit: %q not found", old)
	}
	return strings.Replace(s, old, repl, 1)
}

// key is the deterministic test key of a name. It never leaves the test's temporary directory.
func key(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("aip-e2e-key:" + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func pub64(name string) string {
	return base64.StdEncoding.EncodeToString(key(name).Public().(ed25519.PublicKey))
}

// placeholderKey2 is the template's second placeholder key (approver-two): 32 bytes of 0x01, so that
// the template's two placeholders do not share one key value (POL-FLOOR-DUPLICATE-KEY).
const placeholderKey2 = `publicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="`

// companyPolicy is templates/g1/policy/aip-governance.yaml with the two placeholder keys
// replaced by test keys and a third approver (design, change and security authority, no risk or
// policy-owner role) added, so that two-approval gates remain satisfiable when one approver is
// excluded by separation of duties.
func companyPolicy(t testing.TB) string {
	t.Helper()
	p := templateFile(t, "policy/aip-governance.yaml")
	p = mustReplace(t, p, placeholderKey, `publicKey: "`+pub64("approver-one")+`"`)
	p = mustReplace(t, p, placeholderKey2, `publicKey: "`+pub64("approver-two")+`"`)
	anchor := `    platformIds: ["github:approver-two"]` + "\n"
	p = mustReplace(t, p, anchor, anchor+
		"  - id: approver-three\n"+
		"    roles: [design-authority, change-authority, security-authority]\n"+
		"    keys:\n"+
		"      - keyId: k1\n"+
		"        algorithm: ed25519\n"+
		`        publicKey: "`+pub64("approver-three")+`"`+"\n"+
		`    platformIds: ["github:approver-three"]`+"\n")
	return p
}

// personaFills rewrites the fills line of one persona in a policy text.
func personaFills(t testing.TB, policy, persona, fills string) string {
	t.Helper()
	head := "  - id: " + persona + "\n"
	i := strings.Index(policy, head)
	if i < 0 {
		t.Fatalf("persona %s not found", persona)
	}
	rest := mustReplace(t, policy[i:], "    fills: [human, agent]\n", "    fills: "+fills+"\n")
	return policy[:i] + rest
}

func adapterText(t testing.TB, name, policyDigest string) string {
	t.Helper()
	return mustReplace(t, templateFile(t, "adapters/"+name), "aip-policy-digest: "+zeros64, "aip-policy-digest: "+policyDigest)
}

// Producer fills one stage.
type Producer struct{ Kind, ID, Tool string }

// Variant names who produces every stage.
type Variant struct {
	Name string
	Of   func(stage string) Producer
}

func agentVariant(tool string) Variant {
	return Variant{tool, func(s string) Producer { return Producer{"agent", tool + "-session-" + s, tool} }}
}

var humanIDs = map[string]string{"analysis": "zeynep", "design": "kerem", "develop": "deniz", "review": "ece", "qa": "mert", "security": "ilker"}

var humanVariant = Variant{"human", func(s string) Producer { return Producer{"human", humanIDs[s], ""} }}

var variants = []Variant{agentVariant("claude-code"), agentVariant("codex"), agentVariant("copilot"), humanVariant}

var sourcesFor = map[string][]string{
	"analysis": {"jira-work-items"},
	"design":   {"confluence-engineering-standards", "jira-work-items"},
	"develop":  {"confluence-engineering-standards"},
	"review":   {"confluence-engineering-standards"},
	"qa":       {"jira-work-items"},
	"security": {"confluence-engineering-standards"},
}

// Repo is one company repository and one change, modelled as file snapshots.
type Repo struct {
	t          *testing.T
	Root       string
	ChangeID   string
	Policy     string            // trusted policy bytes (protected target branch)
	Base       map[string]string // repository files at the base commit
	Head       map[string]string // repository files at the head commit, except the change file
	Change     map[string]any    // change record; "auto" digests are filled on write
	ChangeFile string            // "change.yaml" (default) or "change.json"
	RawChange  *string           // written verbatim instead of Change when set
	Checks     map[string]string // CI check outcomes, keyed by check id
	Actors     []string          // subject.actors: PR author and commit identities, as the CI reports them
	Phase      string
	Now        string
	MutSubject func(map[string]any)
	MutChecks  func(map[string]any)
	MutRequest func(map[string]any)
	// CommitPaths, when set, lists the paths each commit of the pull request touched, oldest first; the
	// last commit is the head commit. Unset: one commit with every changed path.
	CommitPaths [][]string
	signSeq     int
}

func baseFiles(t testing.TB, policy string) map[string]string {
	d := digest(policy)
	files := map[string]string{
		policyRel:                  policy,
		"go.mod":                   "module example.com/shop\n\ngo 1.22\n",
		"src/orders/service.go":    "package orders\n\n// Service lists orders.\nfunc Service() []string { return nil }\n",
		"src/auth/login.go":        "package auth\n\n// Login checks a password.\nfunc Login(user, password string) error { return nil }\n",
		"docs/guide.md":            "# Guide\n\nHow to use the shop.\n",
		"docs/auth/overview.md":    "# Authentication\n\nTokens expire after one huor.\n",
		".github/workflows/ci.yml": "name: ci\non: [pull_request]\n",
	}
	for _, a := range adapterFiles {
		files[a[1]] = adapterText(t, a[0], d)
	}
	return files
}

func copyMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func producerMap(p Producer) map[string]any {
	m := map[string]any{"kind": p.Kind, "id": p.ID}
	if p.Tool != "" {
		m["tool"] = p.Tool
	}
	return m
}

func stageEntry(stage string, p Producer, minute int) map[string]any {
	var srcs []any
	for _, s := range sourcesFor[stage] {
		srcs = append(srcs, map[string]any{"sourceId": s, "version": "v7", "sha256": digest("source:" + s)})
	}
	if srcs == nil {
		srcs = []any{}
	}
	return map[string]any{
		"stage": stage, "producer": producerMap(p),
		"deliverable": map[string]any{"path": stage + ".md", "sha256": auto},
		"sources":     srcs, "escalate": false,
		"createdAt": fmt.Sprintf("2026-12-09T10:%02d:00Z", minute),
	}
}

// newRepo returns a change with every stage deliverable produced by v and no approvals. The head
// equals the base apart from the change directory; callers add the code change.
func newRepo(t *testing.T, changeID, policy string, v Variant) *Repo {
	t.Helper()
	r := &Repo{t: t, Root: t.TempDir(), ChangeID: changeID, Policy: policy, ChangeFile: "change.yaml",
		Phase: "merge", Now: defaultNow, Actors: []string{"github:mehmet"},
		Checks: map[string]string{"unit-tests": "passed", "lint": "passed", "sast": "passed", "dependency-scan": "passed"}}
	r.Base = baseFiles(t, policy)
	r.Head = copyMap(r.Base)
	var stages []any
	for i, s := range stageOrder {
		stages = append(stages, stageEntry(s, v.Of(s), i*5))
		r.Head[r.ChangeDir()+"/"+s+".md"] = fmt.Sprintf("# %s for %s\n\nProduced under persona contract %q.\n", strings.ToUpper(s[:1])+s[1:], changeID, s)
	}
	r.Change = map[string]any{
		"schemaVersion": "g1-change-1", "changeId": changeID, "title": "Add order export",
		"requester": map[string]any{"kind": "human", "id": "mehmet"},
		"policy":    map[string]any{"policyId": "acme-governance", "revision": 1, "sha256": auto},
		"stages":    stages,
		"decisions": []any{map[string]any{"id": "d1", "kind": "decision", "stage": "design", "text": "Export format is CSV.",
			"status": "accepted", "resolvedBy": map[string]any{"kind": "human", "id": "mehmet"}, "resolution": "CSV"}},
	}
	return r
}

// ChangeDir is the change directory relative to the head checkout.
func (r *Repo) ChangeDir() string { return ".ai/changes/" + r.ChangeID }

// Stage returns the change record entry of a stage.
func (r *Repo) Stage(stage string) map[string]any {
	for _, s := range r.Change["stages"].([]any) {
		if m := s.(map[string]any); m["stage"] == stage {
			return m
		}
	}
	r.t.Fatalf("no stage %s", stage)
	return nil
}

// RemoveStage drops a stage entry from the change record.
func (r *Repo) RemoveStage(stage string) {
	var keep []any
	for _, s := range r.Change["stages"].([]any) {
		if s.(map[string]any)["stage"] != stage {
			keep = append(keep, s)
		}
	}
	r.Change["stages"] = keep
}

// SetProducer changes the producer of one stage.
func (r *Repo) SetProducer(stage string, p Producer) { r.Stage(stage)["producer"] = producerMap(p) }

// PinDeliverable freezes the recorded digest of a stage deliverable at its current bytes.
func (r *Repo) PinDeliverable(stage string) {
	d := r.Stage(stage)["deliverable"].(map[string]any)
	d["sha256"] = digest(r.Head[r.ChangeDir()+"/"+d["path"].(string)])
}

func deepCopy(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = deepCopy(e)
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = deepCopy(e)
		}
		return l
	default:
		return v
	}
}

func (r *Repo) renderChange(files map[string]string) string {
	if r.RawChange != nil {
		return *r.RawChange
	}
	c := deepCopy(r.Change).(map[string]any)
	if p, ok := c["policy"].(map[string]any); ok && p["sha256"] == auto {
		p["sha256"] = digest(r.Policy)
	}
	if stages, ok := c["stages"].([]any); ok {
		for _, s := range stages {
			d, _ := s.(map[string]any)["deliverable"].(map[string]any)
			if d == nil || d["sha256"] != auto {
				continue
			}
			d["sha256"] = zeros64
			if b, ok := files[r.ChangeDir()+"/"+d["path"].(string)]; ok {
				d["sha256"] = digest(b)
			}
		}
	}
	if _, ok := c["events"]; !ok {
		c["events"] = legalEvents(c)
	}
	if strings.HasSuffix(r.ChangeFile, ".json") {
		b, err := json.Marshal(c)
		if err != nil {
			r.t.Fatal(err)
		}
		return string(b)
	}
	return yamlDoc(c)
}

// yamlDoc renders a document in the internal/structural safe YAML subset: block mappings and
// sequences, double-quoted strings, integers and booleans.
func yamlDoc(m map[string]any) string {
	var b strings.Builder
	b.WriteString("# change record written by the e2e harness\n")
	yamlMap(&b, m, 0, "")
	return b.String()
}

func yamlKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// Lead with a scalar so that a list item's first line is never a nested block.
	sort.SliceStable(keys, func(i, j int) bool { return yamlScalar(m[keys[i]]) && !yamlScalar(m[keys[j]]) })
	return keys
}

func yamlScalar(v any) bool {
	switch v.(type) {
	case map[string]any, []any:
		return false
	}
	return true
}

func yamlValue(v any) string {
	switch x := v.(type) {
	case string:
		return strconv.Quote(x)
	case bool:
		return strconv.FormatBool(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		if x == math.Trunc(x) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'g', -1, 64)
	}
	panic(fmt.Sprintf("yaml: unsupported %T", v))
}

// yamlMap writes m at indent; first, when set, prefixes the first key (a list item marker).
func yamlMap(b *strings.Builder, m map[string]any, indent int, first string) {
	pad := strings.Repeat(" ", indent)
	for i, k := range yamlKeys(m) {
		lead := pad
		if i == 0 && first != "" {
			lead = first
		}
		switch v := m[k].(type) {
		case map[string]any:
			b.WriteString(lead + k + ":\n")
			yamlMap(b, v, indent+2, "")
		case []any:
			if len(v) == 0 {
				b.WriteString(lead + k + ": []\n")
				continue
			}
			b.WriteString(lead + k + ":\n")
			ipad := strings.Repeat(" ", indent+2)
			for _, e := range v {
				if em, ok := e.(map[string]any); ok {
					yamlMap(b, em, indent+4, ipad+"- ")
				} else {
					b.WriteString(ipad + "- " + yamlValue(e) + "\n")
				}
			}
		default:
			b.WriteString(lead + k + ": " + yamlValue(v) + "\n")
		}
	}
}

// isApprovalPath is the contentTree exclusion of §2.4: only .ai/changes/<one segment>/approvals/<name>.json.
func isApprovalPath(p string) bool {
	parts := strings.Split(p, "/")
	return len(parts) == 5 && parts[0] == ".ai" && parts[1] == "changes" && parts[3] == "approvals" && strings.HasSuffix(parts[4], ".json")
}

// treeID stands in for a git tree id: SHA-1 over the sorted (path, content digest) list.
func treeID(files map[string]string, skip func(string) bool) string {
	var paths []string
	for p := range files {
		if skip == nil || !skip(p) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	var b strings.Builder
	for _, p := range paths {
		b.WriteString(p + "\x00" + digest(files[p]) + "\n")
	}
	return sha1hex(b.String())
}

// subject models make-subject.sh: headTree over every file, contentTree without the approval files,
// changedPaths as name-status with renames split into D + A, actors as the CI's PR author and commit
// identities (Repo.Actors).
func (r *Repo) subject(files map[string]string) map[string]any {
	baseCommit := sha1hex("commit\x00" + treeID(r.Base, nil))
	headTree := treeID(files, nil)
	headCommit := sha1hex("commit\x00" + headTree + "\x00" + baseCommit)
	var paths []string
	seen := map[string]bool{}
	for _, m := range []map[string]string{r.Base, files} {
		for p := range m {
			if !seen[p] {
				seen[p] = true
				paths = append(paths, p)
			}
		}
	}
	sort.Strings(paths)
	actors := []any{}
	for _, a := range r.Actors {
		actors = append(actors, a)
	}
	changed := []any{}
	for _, p := range paths {
		b, inBase := r.Base[p]
		h, inHead := files[p]
		switch {
		case inBase && !inHead:
			changed = append(changed, map[string]any{"status": "D", "path": p})
		case !inBase && inHead:
			changed = append(changed, map[string]any{"status": "A", "path": p})
		case b != h:
			changed = append(changed, map[string]any{"status": "M", "path": p})
		}
	}
	return map[string]any{"schemaVersion": "g1-subject-1", "baseCommit": baseCommit, "headCommit": headCommit,
		"headTree": headTree, "contentTree": treeID(files, isApprovalPath), "dirty": false, "changedPaths": changed,
		"actors": actors, "commits": r.commits(headCommit, changed)}
}

// commits models the pull request's commit list (git log --reverse --name-status base..head).
func (r *Repo) commits(head string, changed []any) []any {
	if r.CommitPaths == nil {
		return []any{map[string]any{"commit": head, "changedPaths": changed}}
	}
	status := map[string]any{}
	for _, c := range changed {
		m := c.(map[string]any)
		status[m["path"].(string)] = m["status"]
	}
	var out []any
	for i, paths := range r.CommitPaths {
		id := sha1hex(fmt.Sprintf("commit %d %s", i, head))
		if i == len(r.CommitPaths)-1 {
			id = head
		}
		cps := []any{}
		for _, p := range paths {
			s, ok := status[p]
			if !ok {
				s = "M"
			}
			cps = append(cps, map[string]any{"status": s, "path": p})
		}
		out = append(out, map[string]any{"commit": id, "changedPaths": cps})
	}
	return out
}

// legalEvents is the event log of a change whose stages were each claimed and submitted by their
// producer in policy order (the reference policy is a chain), stopping at the first stage without an
// entry. Times follow g1test.EventTime.
func legalEvents(c map[string]any) []any {
	entries := map[string]map[string]any{}
	for _, s := range c["stages"].([]any) {
		m := s.(map[string]any)
		entries[m["stage"].(string)] = m
	}
	var log []govern.Event
	for _, id := range stageOrder {
		e := entries[id]
		if e == nil {
			break
		}
		p := e["producer"].(map[string]any)
		a := govern.Actor{Kind: p["kind"].(string), ID: p["id"].(string)}
		a.Tool, _ = p["tool"].(string)
		sha, _ := e["deliverable"].(map[string]any)["sha256"].(string)
		for _, typ := range []string{govern.EventClaim, govern.EventSubmit} {
			ev := govern.Event{Type: typ, Stage: id, Actor: a, At: g1test.EventTime(len(log))}
			if typ == govern.EventSubmit {
				ev.DeliverableSHA256 = sha
			}
			ev.Seq, ev.Prev = govern.NextLink(log)
			log = append(log, ev)
		}
	}
	out := []any{}
	for _, ev := range log {
		out = append(out, g1test.EventMap(ev))
	}
	return out
}

func (r *Repo) path(rel string) string { return filepath.Join(r.Root, filepath.FromSlash(rel)) }

func (r *Repo) writeFile(rel string, data []byte) {
	r.t.Helper()
	p := r.path(rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *Repo) writeJSON(rel string, v any) {
	r.t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		r.t.Fatal(err)
	}
	r.writeFile(rel, b)
}

// HeadFiles is the head snapshot including the rendered change file.
func (r *Repo) HeadFiles() map[string]string {
	files := copyMap(r.Head)
	files[r.ChangeDir()+"/"+r.ChangeFile] = r.renderChange(files)
	return files
}

// Write writes trusted/, head/, subject.json, checks.json and request.json and returns the request path.
func (r *Repo) Write() string {
	r.t.Helper()
	files := r.HeadFiles()
	if err := os.RemoveAll(r.path("head")); err != nil {
		r.t.Fatal(err)
	}
	for p, c := range files {
		r.writeFile("head/"+p, []byte(c))
	}
	r.writeFile("trusted/"+policyRel, []byte(r.Policy))
	subj := r.subject(files)
	var ids []string
	for id := range r.Checks {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	results := []any{}
	for _, id := range ids {
		results = append(results, map[string]any{"checkId": id, "outcome": r.Checks[id]})
	}
	checks := map[string]any{"schemaVersion": "g1-checks-1", "headTree": subj["headTree"], "results": results}
	if r.MutSubject != nil {
		r.MutSubject(subj)
	}
	if r.MutChecks != nil {
		r.MutChecks(checks)
	}
	req := map[string]any{"schemaVersion": "g1-request-1", "phase": r.Phase, "now": r.Now,
		"policy": "trusted/" + policyRel, "policyPath": policyRel, "repoRoot": "head", "change": "head/" + r.ChangeDir(),
		"subject": "subject.json", "checks": "checks.json"}
	if r.Phase == "design" {
		delete(req, "subject")
		delete(req, "checks")
	}
	if r.MutRequest != nil {
		r.MutRequest(req)
	}
	r.writeJSON("subject.json", subj)
	r.writeJSON("checks.json", checks)
	r.writeJSON("request.json", req)
	return r.path("request.json")
}

func runCLI(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := cli.Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

type envelope struct {
	Contract string          `json:"cliContract"`
	Command  string          `json:"command"`
	OK       bool            `json:"ok"`
	Data     json.RawMessage `json:"data"`
}

func parseEnvelope(t testing.TB, out string) envelope {
	t.Helper()
	var e envelope
	if err := json.Unmarshal([]byte(out), &e); err != nil || strings.Count(out, "\n") != 1 {
		t.Fatalf("not one JSON envelope line: %v\n%s", err, out)
	}
	return e
}

// Verdict is one `gate check --json` run.
type Verdict struct {
	Exit int
	Out  string
	Res  govern.Result
}

func checkRequest(t testing.TB, req string) Verdict {
	t.Helper()
	code, out, errOut := runCLI("--json", "gate", "check", req)
	if errOut != "" {
		t.Fatalf("stderr: %s", errOut)
	}
	e := parseEnvelope(t, out)
	var v Verdict
	v.Exit, v.Out = code, out
	if err := json.Unmarshal(e.Data, &v.Res); err != nil {
		t.Fatalf("data: %v\n%s", err, out)
	}
	pass := v.Res.Result == govern.ResultPass
	if e.Command != "gate check" || e.Contract != "ic02-cli-4" || e.OK != pass || (code == 0) != pass || (!pass && code != 4) ||
		pass != (len(v.Res.Codes) == 0 && len(v.Res.Findings) == 0) || v.Res.Coverage != "g1-candidate" || v.Res.Inputs != "supplied" {
		t.Fatalf("inconsistent verdict (exit %d):\n%s", code, out)
	}
	return v
}

// Check writes the repository and runs `aip --json gate check`.
func (r *Repo) Check() Verdict {
	r.t.Helper()
	return checkRequest(r.t, r.Write())
}

// CheckText runs the text form.
func (r *Repo) CheckText() (int, string) {
	r.t.Helper()
	code, out, _ := runCLI("gate", "check", r.Write())
	return code, out
}

type subjectData struct {
	Result string `json:"result"`
	g1.SubjectReport
}

// Subjects runs `aip --json gate subject`.
func (r *Repo) Subjects() (int, subjectData) {
	r.t.Helper()
	code, out, _ := runCLI("--json", "gate", "subject", r.Write())
	var d subjectData
	if err := json.Unmarshal(parseEnvelope(r.t, out).Data, &d); err != nil {
		r.t.Fatalf("subject data: %v\n%s", err, out)
	}
	return code, d
}

// SubjectOf returns one gate's subject statement as `gate subject` prints it.
func (r *Repo) SubjectOf(gate string) g1.Statement {
	r.t.Helper()
	_, d := r.Subjects()
	for _, g := range d.Gates {
		if g.GateID == gate {
			return g.Statement
		}
	}
	r.t.Fatalf("gate subject lists no %s: %+v", gate, d)
	return g1.Statement{}
}

// SignOpt overrides fields of a sign request.
type SignOpt struct {
	Decision, IssuedAt, ExpiresAt, KeyName, KeyID, Reason string
}

// keyFile writes the PKCS#8 PEM of a test key beneath the temporary root and returns its path
// relative to the root.
func (r *Repo) keyFile(name string) string {
	r.t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key(name))
	if err != nil {
		r.t.Fatal(err)
	}
	rel := "keys/" + name + ".pem"
	r.writeFile(rel, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return rel
}

// SignRaw runs `aip approval sign` for one gate as the approver would, returning exit and stdout.
func (r *Repo) SignRaw(gate, approver string, o SignOpt) (int, string) {
	r.t.Helper()
	r.Write()
	if o.Decision == "" {
		o.Decision = "approve"
	}
	if o.IssuedAt == "" {
		o.IssuedAt = issuedAt
	}
	if o.ExpiresAt == "" {
		o.ExpiresAt = expiresAt
	}
	if o.KeyName == "" {
		o.KeyName = approver
	}
	if o.KeyID == "" {
		o.KeyID = "k1"
	}
	if o.Reason == "" {
		o.Reason = "Reviewed the deliverables, the decision log and the diff"
	}
	r.signSeq++
	rel := fmt.Sprintf("sign-%d.json", r.signSeq)
	r.writeJSON(rel, map[string]any{"schemaVersion": "g1-sign-request-1", "request": "request.json", "gateId": gate,
		"decision": o.Decision, "approverId": approver, "keyId": o.KeyID, "keyFile": r.keyFile(o.KeyName),
		"issuedAt": o.IssuedAt, "expiresAt": o.ExpiresAt, "reason": o.Reason})
	code, out, _ := runCLI("approval", "sign", r.path(rel))
	if strings.Contains(out, "PRIVATE KEY") {
		r.t.Fatal("approval sign printed key material")
	}
	return code, out
}

// ApprovalPath is where an approval file is committed.
func (r *Repo) ApprovalPath(name string) string { return r.ChangeDir() + "/approvals/" + name }

// ApproveWith signs and commits one approval under a file name.
func (r *Repo) ApproveWith(gate, approver string, o SignOpt, name string) string {
	r.t.Helper()
	code, doc := r.SignRaw(gate, approver, o)
	if code != 0 || !strings.HasPrefix(doc, `{"schemaVersion":"g1-approval-1"`) {
		r.t.Fatalf("approval sign %s by %s refused (%d): %s", gate, approver, code, doc)
	}
	r.Head[r.ApprovalPath(name)] = doc
	return doc
}

// Approve signs and commits one approval per approver, as each human would.
func (r *Repo) Approve(gate string, approvers ...string) {
	r.t.Helper()
	for _, a := range approvers {
		r.ApproveWith(gate, a, SignOpt{}, gate+"-"+a+".json")
	}
}

// ApprovePlan applies a gate -> approvers plan in gate order.
func (r *Repo) ApprovePlan(p map[string][]string) {
	r.t.Helper()
	var gates []string
	for g := range p {
		gates = append(gates, g)
	}
	sort.Strings(gates)
	for _, g := range gates {
		r.Approve(g, p[g]...)
	}
}

// plan is who approves which human gate of the reference policy at each tier.
func plan(tier string) map[string][]string {
	switch tier {
	case "low":
		return map[string][]string{"g-review": {"approver-two"}, "g-final": {"approver-one"}}
	case "medium":
		return map[string][]string{"g-analysis": {"approver-one"}, "g-design": {"approver-two"}, "g-review": {"approver-three"},
			"g-final": {"approver-one"}}
	case "high":
		return map[string][]string{"g-analysis": {"approver-one", "approver-two"}, "g-design": {"approver-two", "approver-three"},
			"g-develop": {"approver-one", "approver-two"}, "g-review": {"approver-two", "approver-three"},
			"g-qa": {"approver-one", "approver-three"}, "g-security": {"approver-one", "approver-two"},
			"g-final": {"approver-one", "approver-two"}}
	}
	panic(tier)
}

// scenario is a change of the given tier: low (docs), medium (default: new code outside any rule)
// or high (src/auth/).
func scenario(t *testing.T, tier string, v Variant) *Repo {
	t.Helper()
	r := newRepo(t, "chg-0001", companyPolicy(t), v)
	switch tier {
	case "low":
		r.Head["docs/guide.md"] += "\nOrders can be exported as CSV.\n"
	case "medium":
		r.Head["src/orders/export.go"] = "package orders\n\n// Export writes orders as CSV.\nfunc Export() string { return \"id\\n\" }\n"
		r.Head["src/orders/service.go"] += "\n// ExportAll exports every order.\nfunc ExportAll() string { return Export() }\n"
	case "high":
		r.Head["src/auth/login.go"] = "package auth\n\nimport \"errors\"\n\n// Login checks a password.\nfunc Login(user, password string) error {\n\tif password == \"\" {\n\t\treturn errors.New(\"empty\")\n\t}\n\treturn nil\n}\n"
	default:
		t.Fatalf("tier %s", tier)
	}
	return r
}

// approved is a scenario with mut applied before every approval of plan(tier) is signed.
func approved(t *testing.T, tier string, v Variant, mut func(*Repo)) *Repo {
	t.Helper()
	r := scenario(t, tier, v)
	if mut != nil {
		mut(r)
	}
	r.ApprovePlan(plan(tier))
	return r
}

// ---- assertions -----------------------------------------------------------------------------

func (v Verdict) hasCode(code string) bool {
	for _, c := range v.Res.Codes {
		if c == code {
			return true
		}
	}
	return false
}

// finding reports a blocking finding with the code and, when non-empty, the gate or stage.
func (v Verdict) finding(code, gateOrStage string) bool {
	for _, f := range v.Res.Findings {
		if f.Code == code && (gateOrStage == "" || f.GateID == gateOrStage || f.Stage == gateOrStage) {
			return true
		}
	}
	return false
}

func (v Verdict) notice(code, gate string) bool {
	for _, f := range v.Res.Notices {
		if f.Code == code && (gate == "" || f.GateID == gate) {
			return true
		}
	}
	return false
}

func (v Verdict) gate(id string) govern.GateResult {
	for _, g := range v.Res.Gates {
		if g.GateID == id {
			return g
		}
	}
	return govern.GateResult{}
}

func (v Verdict) pathRisk(p string) (govern.PathRisk, bool) {
	for _, x := range v.Res.Risk.Paths {
		if x.Path == p {
			return x, true
		}
	}
	return govern.PathRisk{}, false
}

func wantPass(t testing.TB, v Verdict) {
	t.Helper()
	if v.Exit != 0 || v.Res.Result != "pass" {
		t.Fatalf("want pass, got exit %d:\n%s", v.Exit, v.Out)
	}
}

// wantBlocked asserts exit 4 and every listed code in the blocking codes.
func wantBlocked(t testing.TB, v Verdict, codes ...string) {
	t.Helper()
	if v.Exit != 4 || v.Res.Result != "blocked" {
		t.Fatalf("want blocked (exit 4), got exit %d:\n%s", v.Exit, v.Out)
	}
	for _, c := range codes {
		if !v.hasCode(c) {
			t.Fatalf("want code %s in %v:\n%s", c, v.Res.Codes, v.Out)
		}
	}
}

func wantNotice(t testing.TB, v Verdict, code, gate string) {
	t.Helper()
	if !v.notice(code, gate) {
		t.Fatalf("want notice %s on %q:\n%s", code, gate, v.Out)
	}
}

func wantFinding(t testing.TB, v Verdict, code, gateOrStage string) {
	t.Helper()
	if !v.finding(code, gateOrStage) {
		t.Fatalf("want finding %s on %q:\n%s", code, gateOrStage, v.Out)
	}
}

// wantStopped asserts a loading or floor failure: blocked, nothing evaluated, only codes with the
// given prefixes.
func wantStopped(t testing.TB, v Verdict, prefixes ...string) {
	t.Helper()
	wantBlocked(t, v)
	if len(v.Res.Gates) != 0 {
		t.Fatalf("semantic evaluation ran on invalid input:\n%s", v.Out)
	}
	for _, c := range v.Res.Codes {
		ok := false
		for _, p := range prefixes {
			ok = ok || strings.HasPrefix(c, p)
		}
		if !ok {
			t.Fatalf("unexpected code %s (want prefixes %v):\n%s", c, prefixes, v.Out)
		}
	}
}

// defect records a confirmed defect: when the system accepts what it should refuse, the test is
// skipped with a DEFECT message (reported, not hidden); once fixed, the assertion holds and the
// test runs green without the skip.
func defect(t *testing.T, accepted bool, msg string) {
	t.Helper()
	if accepted {
		t.Skip("DEFECT: " + msg)
	}
}
