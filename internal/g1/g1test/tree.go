// Package g1test builds complete G1 request trees in a temporary directory for tests of internal/g1
// and internal/cli. Keys are derived at run time from fixed seeds with ed25519.NewKeyFromSeed; no
// private key is stored in the repository. Key files are written only beneath the test's temporary
// directory.
package g1test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/barisakdas/aip/internal/govern"
)

// Fixed commit and tree ids of the default subject.
var (
	Base        = strings.Repeat("1", 40)
	Head        = strings.Repeat("2", 40)
	HeadTree    = strings.Repeat("3", 40)
	ContentTree = strings.Repeat("4", 40)
)

// ChangeID is the change id of the default tree; ChangeRel its directory relative to the head checkout.
const (
	ChangeID  = "chg-0001"
	ChangeRel = ".ai/changes/" + ChangeID
	// PolicyRel is the repository-relative path of the policy copy inside the head checkout.
	PolicyRel = ".ai/standards/aip-governance.json"
	// Actor is the default subject.actors entry: the requester's platform id, not an approver's.
	Actor = "github:mehmet"
)

// Key returns the deterministic test key of a name (seed = SHA-256 of "g1test:" + name).
func Key(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("g1test:" + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

// PublicB64 is the policy encoding of a test key's public half.
func PublicB64(name string) string {
	return base64.StdEncoding.EncodeToString(Key(name).Public().(ed25519.PublicKey))
}

const policyTemplate = `{"schemaVersion":"g1-policy-1","policyId":"acme","revision":1,
"personas":[
 {"id":"architect","title":"Architect","purpose":"Design","fills":["human","agent"],"sources":["arch-std"],"tools":[],"escalatesTo":"human"},
 {"id":"developer","title":"Developer","purpose":"Code","fills":["human","agent"],"sources":[],"tools":[],"escalatesTo":"human"},
 {"id":"reviewer","title":"Reviewer","purpose":"Review","fills":["human","agent"],"sources":[],"tools":[],"escalatesTo":"human"}],
"sources":[{"id":"arch-std","system":"confluence","transport":"mcp","access":"read","authorityClass":"approved-standard","mandatoryFor":["architect"]}],
"checks":[{"id":"unit-tests"}],
"stages":[
 {"id":"design","persona":"architect","dependsOn":[],"subject":"deliverable","reviews":[],"requiredChecks":{"low":[],"medium":[],"high":[]},
  "gate":{"id":"g-design","mode":{"low":"auto","medium":"human","high":"human"},"approverRoles":["design-authority"],"minApprovals":{"low":1,"medium":1,"high":1}}},
 {"id":"implementation","persona":"developer","dependsOn":["design"],"subject":"tree","reviews":[],"requiredChecks":{"low":["unit-tests"],"medium":["unit-tests"],"high":["unit-tests"]},
  "gate":{"id":"g-impl","mode":{"low":"auto","medium":"auto","high":"human"},"approverRoles":["change-authority"],"minApprovals":{"low":1,"medium":1,"high":1}}},
 {"id":"review","persona":"reviewer","dependsOn":["implementation"],"subject":"tree","reviews":["implementation"],"requiredChecks":{"low":[],"medium":[],"high":[]},
  "gate":{"id":"g-review","mode":{"low":"auto","medium":"human","high":"human"},"approverRoles":["change-authority"],"minApprovals":{"low":1,"medium":1,"high":1}}}],
"finalGate":{"id":"g-final","approverRoles":["change-authority"],"minApprovals":{"low":1,"medium":1,"high":2}},
"risk":{"default":"medium","rules":[{"id":"docs","tier":"low","paths":["docs/"]},{"id":"auth","tier":"high","paths":["src/auth/"]}],"overrideRoles":["risk-authority"],"policyOwnerRoles":["policy-owner"]},
"protectedPaths":[".github/workflows/"],
"approvers":[
 {"id":"ayse","roles":["design-authority","change-authority","risk-authority","policy-owner"],"keys":[{"keyId":"k1","algorithm":"ed25519","publicKey":"KEY_AYSE"}],"platformIds":["github:ayse"]},
 {"id":"burak","roles":["change-authority"],"keys":[{"keyId":"k1","algorithm":"ed25519","publicKey":"KEY_BURAK"}],"platformIds":["github:burak"]}],
"adapters":[{"path":"AGENTS.md"}]}`

// Tree is one request tree. Tests mutate the maps, then call Write. Layout under Root:
//
//	trusted/policy.json        the trusted policy (Policy)
//	head/                      repoRoot: AGENTS.md, the policy copy (HeadPolicy) and the change
//	head/.ai/changes/chg-0001/ change.json (Change), the deliverables, approvals/
//	request.json subject.json checks.json [attestations.json]
type Tree struct {
	T            testing.TB
	Root         string
	Request      map[string]any
	Policy       map[string]any
	HeadPolicy   map[string]any // nil: a byte copy of Policy
	Change       map[string]any
	Subject      map[string]any
	Checks       map[string]any
	Attestations map[string]any             // nil: none
	Deliverables map[string]string          // path relative to the change directory -> content
	Adapter      func(digest string) string // AGENTS.md content; nil: no file
	PolicyBytes  []byte                     // set by Write
}

func decode(t testing.TB, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// Policy returns a fresh default policy map.
func Policy(t testing.TB) map[string]any {
	s := strings.NewReplacer("KEY_AYSE", PublicB64("ayse"), "KEY_BURAK", PublicB64("burak")).Replace(policyTemplate)
	return decode(t, s)
}

// New returns the default merge-phase tree in a new temporary directory: medium risk, every stage
// produced by an agent, no approvals.
func New(t testing.TB) *Tree {
	tr := &Tree{T: t, Root: t.TempDir(), Policy: Policy(t)}
	tr.Request = decode(t, `{"schemaVersion":"g1-request-1","phase":"merge","now":"2026-12-09T12:30:00Z",
		"policy":"trusted/policy.json","policyPath":"`+PolicyRel+`","repoRoot":"head","change":"head/`+ChangeRel+`",
		"subject":"subject.json","checks":"checks.json"}`)
	tr.Change = decode(t, `{"schemaVersion":"g1-change-1","changeId":"`+ChangeID+`","title":"Add order export",
		"requester":{"kind":"human","id":"mehmet"},"policy":{"policyId":"acme","revision":1,"sha256":"`+strings.Repeat("0", 64)+`"},
		"stages":[
		 {"stage":"design","producer":{"kind":"agent","id":"session-1","tool":"claude-code"},"deliverable":{"path":"design.md","sha256":"x"},
		  "sources":[{"sourceId":"arch-std","version":"v1","sha256":"`+strings.Repeat("c", 64)+`"}],"escalate":false,"createdAt":"2026-12-09T10:00:00Z"},
		 {"stage":"implementation","producer":{"kind":"agent","id":"session-2","tool":"codex"},"deliverable":{"path":"impl.md","sha256":"x"},
		  "sources":[],"escalate":false,"createdAt":"2026-12-09T10:10:00Z"},
		 {"stage":"review","producer":{"kind":"agent","id":"session-3","tool":"copilot"},"deliverable":{"path":"review.md","sha256":"x"},
		  "sources":[],"escalate":false,"createdAt":"2026-12-09T10:20:00Z"}],
		"decisions":[]}`)
	tr.Subject = decode(t, `{"schemaVersion":"g1-subject-1","baseCommit":"`+Base+`","headCommit":"`+Head+`","headTree":"`+HeadTree+`",
		"contentTree":"`+ContentTree+`","dirty":false,"actors":["`+Actor+`"],"changedPaths":[{"status":"M","path":"src/app/main.go"},
		{"status":"A","path":"`+ChangeRel+`/change.json"},{"status":"A","path":"`+ChangeRel+`/design.md"}]}`)
	tr.Checks = decode(t, `{"schemaVersion":"g1-checks-1","headTree":"`+HeadTree+`","results":[{"checkId":"unit-tests","outcome":"passed"}]}`)
	tr.Deliverables = map[string]string{"design.md": "# Design\n", "impl.md": "# Implementation\n", "review.md": "# Review\n"}
	tr.Adapter = func(d string) string { return "# Agents\n\n<!-- aip-policy-digest: " + d + " -->\n" }
	return tr
}

// Design turns the tree into a design-phase request (no subject, checks or policyPath).
func (tr *Tree) Design() {
	tr.Request["phase"] = "design"
	delete(tr.Request, "subject")
	delete(tr.Request, "checks")
	delete(tr.Request, "policyPath")
}

// Path joins slash-separated parts beneath Root.
func (tr *Tree) Path(rel string) string { return filepath.Join(tr.Root, filepath.FromSlash(rel)) }

// ChangeDir is the change directory on disk.
func (tr *Tree) ChangeDir() string { return tr.Path("head/" + ChangeRel) }

// WriteFile writes bytes beneath Root, creating directories.
func (tr *Tree) WriteFile(rel string, data []byte) {
	tr.T.Helper()
	p := tr.Path(rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		tr.T.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		tr.T.Fatal(err)
	}
}

func (tr *Tree) marshal(v any) []byte {
	tr.T.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		tr.T.Fatal(err)
	}
	return b
}

// Digest is lowercase hex SHA-256.
func Digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Write writes the whole tree and returns the request path. The change record's policy digest and
// deliverable digests are set to the actual values where they still hold the placeholders (zeros, "x").
func (tr *Tree) Write() string {
	tr.T.Helper()
	tr.PolicyBytes = tr.marshal(tr.Policy)
	digest := Digest(tr.PolicyBytes)
	if ref, ok := tr.Change["policy"].(map[string]any); ok && ref["sha256"] == strings.Repeat("0", 64) {
		ref["sha256"] = digest
	}
	if stages, ok := tr.Change["stages"].([]any); ok {
		for _, s := range stages {
			d, _ := s.(map[string]any)["deliverable"].(map[string]any)
			if d == nil || d["sha256"] != "x" {
				continue
			}
			if content, ok := tr.Deliverables[d["path"].(string)]; ok {
				d["sha256"] = Digest([]byte(content))
			} else {
				d["sha256"] = strings.Repeat("d", 64)
			}
		}
	}
	tr.WriteFile("trusted/policy.json", tr.PolicyBytes)
	if tr.HeadPolicy != nil {
		tr.WriteFile("head/"+PolicyRel, tr.marshal(tr.HeadPolicy))
	} else {
		tr.WriteFile("head/"+PolicyRel, tr.PolicyBytes)
	}
	if tr.Adapter != nil {
		tr.WriteFile("head/AGENTS.md", []byte(tr.Adapter(digest)))
	}
	change := tr.Change
	if _, ok := change["events"]; !ok {
		change = shallow(change)
		change["events"] = LegalEvents(tr.Policy, change)
	}
	tr.WriteFile("head/"+ChangeRel+"/change.json", tr.marshal(change))
	for p, c := range tr.Deliverables {
		tr.WriteFile("head/"+ChangeRel+"/"+p, []byte(c))
	}
	subject := tr.Subject
	if _, ok := subject["commits"]; !ok && subject != nil {
		subject = shallow(subject)
		subject["commits"] = []any{map[string]any{"commit": subject["headCommit"], "changedPaths": subject["changedPaths"]}}
	}
	tr.WriteFile("subject.json", tr.marshal(subject))
	tr.WriteFile("checks.json", tr.marshal(tr.Checks))
	if tr.Attestations != nil {
		tr.WriteFile("attestations.json", tr.marshal(tr.Attestations))
		tr.Request["attestations"] = "attestations.json"
	}
	tr.WriteFile("request.json", tr.marshal(tr.Request))
	return tr.Path("request.json")
}

func shallow(m map[string]any) map[string]any {
	out := make(map[string]any, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

// EventTime is the time of the n-th generated event (0-based): 2026-12-09T09:00:00Z plus n minutes.
func EventTime(n int) string {
	return time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC).Add(time.Duration(n) * time.Minute).Format(time.RFC3339)
}

// LegalEvents returns a legal g1-change-1 event log for a change: every stage of the policy that has an
// entry in the change is claimed and submitted by its producer, in dependency order, with the entry's
// recorded deliverable digest. Times follow EventTime.
func LegalEvents(policy, change map[string]any) []any {
	entries := map[string]map[string]any{}
	for _, s := range anyList(change["stages"]) {
		if m, ok := s.(map[string]any); ok {
			id, _ := m["stage"].(string)
			entries[id] = m
		}
	}
	done := map[string]bool{}
	var log []govern.Event
	for progress := true; progress; {
		progress = false
		for _, s := range anyList(policy["stages"]) {
			st, _ := s.(map[string]any)
			id, _ := st["id"].(string)
			entry := entries[id]
			if done[id] || entry == nil {
				continue
			}
			ready := true
			for _, d := range anyList(st["dependsOn"]) {
				ready = ready && done[d.(string)]
			}
			if !ready {
				continue
			}
			p, _ := entry["producer"].(map[string]any)
			a := govern.Actor{}
			a.Kind, _ = p["kind"].(string)
			a.ID, _ = p["id"].(string)
			a.Tool, _ = p["tool"].(string)
			sha := ""
			if d, ok := entry["deliverable"].(map[string]any); ok {
				sha, _ = d["sha256"].(string)
			}
			for _, typ := range []string{govern.EventClaim, govern.EventSubmit} {
				ev := govern.Event{Type: typ, Stage: id, Actor: a, At: EventTime(len(log))}
				if typ == govern.EventSubmit {
					ev.DeliverableSHA256 = sha
				}
				ev.Seq, ev.Prev = govern.NextLink(log)
				log = append(log, ev)
			}
			done[id], progress = true, true
		}
	}
	out := make([]any, 0, len(log))
	for _, ev := range log {
		out = append(out, EventMap(ev))
	}
	return out
}

// EventMap is the g1-change-1 JSON form of an event.
func EventMap(ev govern.Event) map[string]any {
	m := map[string]any{"seq": ev.Seq, "type": ev.Type, "stage": ev.Stage, "actor": actorMap(ev.Actor), "at": ev.At, "prev": ev.Prev}
	if ev.To != nil {
		m["to"] = actorMap(*ev.To)
	}
	for k, v := range map[string]string{"target": ev.Target, "reason": ev.Reason, "deliverableSha256": ev.DeliverableSHA256} {
		if v != "" {
			m[k] = v
		}
	}
	return m
}

func actorMap(a govern.Actor) map[string]any {
	m := map[string]any{"kind": a.Kind, "id": a.ID}
	if a.Tool != "" {
		m["tool"] = a.Tool
	}
	return m
}

func anyList(v any) []any { l, _ := v.([]any); return l }

// KeyFile writes the PKCS#8 PEM of a test key beneath Root/keys and returns its path relative to Root.
func (tr *Tree) KeyFile(name string) string {
	tr.T.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(Key(name))
	if err != nil {
		tr.T.Fatal(err)
	}
	rel := "keys/" + name + ".pem"
	tr.WriteFile(rel, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return rel
}

// SignRequest writes sign-<gate>-<approver>.json beneath Root and returns its path. The key file is
// the approver's own test key unless keyName says otherwise.
func (tr *Tree) SignRequest(gate, approver, keyName string, extra map[string]any) string {
	tr.T.Helper()
	if keyName == "" {
		keyName = approver
	}
	m := map[string]any{"schemaVersion": "g1-sign-request-1", "request": "request.json", "gateId": gate, "decision": "approve",
		"approverId": approver, "keyId": "k1", "keyFile": tr.KeyFile(keyName),
		"issuedAt": "2026-12-09T11:00:00Z", "expiresAt": "2026-12-16T11:00:00Z", "reason": "Reviewed against the agreed scope"}
	for k, v := range extra {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	rel := "sign-" + gate + "-" + approver + ".json"
	tr.WriteFile(rel, tr.marshal(m))
	return tr.Path(rel)
}

// AddApproval writes an approval document into the change's approvals directory.
func (tr *Tree) AddApproval(name string, doc []byte) {
	tr.T.Helper()
	tr.WriteFile("head/"+ChangeRel+"/approvals/"+name, doc)
}
