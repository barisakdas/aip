package g1

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/authority"
	"github.com/barisakdas/aip/internal/g1/g1test"
	"github.com/barisakdas/aip/internal/govern"
)

func check(t *testing.T, req string) govern.Result {
	t.Helper()
	r, err := Check(req, OSFS{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func dump(t *testing.T, v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func requireCodes(t *testing.T, r govern.Result, codes ...string) {
	t.Helper()
	if strings.Join(r.Codes, ",") != strings.Join(codes, ",") {
		t.Fatalf("codes %v, want %v: %s", r.Codes, codes, dump(t, r))
	}
}

func hasNotice(r govern.Result, code, ref string) bool {
	for _, n := range r.Notices {
		if n.Code == code && (ref == "" || n.Ref == ref) {
			return true
		}
	}
	return false
}

// sign runs SignApproval for one gate and approver and writes the document into approvals/.
func sign(t *testing.T, tr *g1test.Tree, gate, approver string) {
	t.Helper()
	a, fs, err := SignApproval(tr.SignRequest(gate, approver, "", nil), OSFS{})
	if err != nil || len(fs) > 0 || a == nil {
		t.Fatalf("sign %s/%s: %v %v", gate, approver, fs, err)
	}
	b, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	tr.AddApproval(gate+"-"+approver+".json", b)
}

func TestDesignPhasePass(t *testing.T) {
	tr := g1test.New(t)
	tr.Design()
	req := tr.Write()
	requireCodes(t, check(t, req), govern.CodeGateApprovalsMissing)
	sign(t, tr, "g-design", "ayse")
	r := check(t, req)
	requireCodes(t, r)
	if r.Result != govern.ResultPass || r.Phase != govern.PhaseDesign || r.Risk.Tier != govern.TierMedium {
		t.Fatalf("design: %s", dump(t, r))
	}
}

// The real flow: subject -> sign -> commit the approvals -> a new subject whose headCommit and
// headTree changed but whose contentTree did not -> pass.
func TestMergeRoundTripWithApprovalCommit(t *testing.T) {
	tr := g1test.New(t)
	req := tr.Write()
	rep, err := Subjects(req, OSFS{})
	if err != nil || len(rep.Findings) != 0 {
		t.Fatalf("subjects: %v %s", err, dump(t, rep))
	}
	var gates []string
	for _, g := range rep.Gates {
		gates = append(gates, g.GateID)
		if g.Statement.GateID != g.GateID || g.Statement.SubjectDigest != g.SubjectDigest || g.Statement.PolicyDigest != rep.PolicyDigest ||
			g.Statement.ChangeID != g1test.ChangeID || g.Statement.SchemaVersion != authority.SchemaVersion {
			t.Fatalf("statement %+v", g)
		}
	}
	if strings.Join(gates, ",") != "g-design,g-impl,g-review,g-final" {
		t.Fatalf("gates %v", gates)
	}
	r := check(t, req)
	requireCodes(t, r, govern.CodeGateApprovalsMissing, govern.CodeStgDependencyBlocked)

	for _, ga := range [][2]string{{"g-design", "ayse"}, {"g-review", "burak"}, {"g-final", "ayse"}} {
		sign(t, tr, ga[0], ga[1])
	}
	r = check(t, req)
	requireCodes(t, r)
	if r.Result != govern.ResultPass || r.PolicyDigest != g1test.Digest(tr.PolicyBytes) {
		t.Fatalf("merge: %s", dump(t, r))
	}

	// The approvals are committed: new head commit and tree, same content tree.
	paths := tr.Subject["changedPaths"].([]any)
	for _, n := range []string{"g-design-ayse", "g-review-burak", "g-final-ayse"} {
		paths = append(paths, map[string]any{"status": "A", "path": g1test.ChangeRel + "/approvals/" + n + ".json"})
	}
	tr.Subject["changedPaths"] = paths
	tr.Subject["headCommit"] = strings.Repeat("5", 40)
	tr.Subject["headTree"] = strings.Repeat("6", 40)
	tr.Checks["headTree"] = strings.Repeat("6", 40)
	tr.Write()
	r = check(t, req)
	requireCodes(t, r)
	records := 0
	for _, p := range r.Risk.Paths {
		if p.ChangeRecord {
			records++
		}
	}
	if r.Risk.Tier != govern.TierMedium || records != 5 {
		t.Fatalf("after approval commit: %s", dump(t, r))
	}

	// A content change makes tree-bound approvals stale; the design approval survives.
	tr.Subject["contentTree"] = strings.Repeat("7", 40)
	tr.Write()
	r = check(t, req)
	requireCodes(t, r, govern.CodeGateApprovalsMissing)
	if !hasNotice(r, govern.CodeAuthStaleSubject, "approvals/g-final-ayse.json") || hasNotice(r, govern.CodeAuthStaleSubject, "approvals/g-design-ayse.json") {
		t.Fatalf("content change: %s", dump(t, r))
	}
}

// The same tree loads with a YAML policy and a YAML change record.
func TestYAMLDocuments(t *testing.T) {
	tr := g1test.New(t)
	tr.Design()
	tr.Write()
	policyYAML := toYAML(t, tr.Policy, 0)
	tr.WriteFile("trusted/policy.yaml", []byte(policyYAML))
	tr.Request["policy"] = "trusted/policy.yaml"
	tr.Change["policy"].(map[string]any)["sha256"] = g1test.Digest([]byte(policyYAML))
	var events []any
	if err := json.Unmarshal(mustJSON(t, g1test.LegalEvents(tr.Policy, tr.Change)), &events); err != nil {
		t.Fatal(err)
	}
	tr.Change["events"] = events
	tr.WriteFile("head/"+g1test.ChangeRel+"/change.yaml", []byte(toYAML(t, tr.Change, 0)))
	if err := os.Remove(filepath.Join(tr.ChangeDir(), "change.json")); err != nil {
		t.Fatal(err)
	}
	tr.WriteFile("request.json", mustJSON(t, tr.Request))
	r := check(t, tr.Path("request.json"))
	requireCodes(t, r, govern.CodeGateApprovalsMissing)
	if r.PolicyDigest != g1test.Digest([]byte(policyYAML)) {
		t.Fatal("policy digest is not over the exact YAML bytes")
	}
	// A structural reject is reported with its own code.
	tr.WriteFile("trusted/policy.yaml", []byte("schemaVersion: &a g1-policy-1\n"))
	r = check(t, tr.Path("request.json"))
	if len(r.Codes) != 1 || !strings.HasPrefix(r.Codes[0], "D3-") || r.Findings[0].Ref != "policy" {
		t.Fatalf("yaml reject: %s", dump(t, r))
	}
}

func mustJSON(t *testing.T, v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// toYAML renders a decoded JSON value as block YAML with every string double-quoted (JSON strings are
// valid YAML double-quoted scalars) and integers plain.
func toYAML(t *testing.T, v any, indent int) string {
	pad := strings.Repeat("  ", indent)
	var b strings.Builder
	switch x := v.(type) {
	case map[string]any:
		keys := sortedKeys(x)
		for _, k := range keys {
			b.WriteString(pad + k + ":")
			b.WriteString(yamlChild(t, x[k], indent))
		}
	case []any:
		for _, e := range x {
			b.WriteString(pad + "-")
			b.WriteString(yamlChild(t, e, indent))
		}
	}
	return b.String()
}

func yamlChild(t *testing.T, v any, indent int) string {
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 {
			return " {}\n"
		}
		return "\n" + toYAML(t, x, indent+1)
	case []any:
		if len(x) == 0 {
			return " []\n"
		}
		return "\n" + toYAML(t, x, indent+1)
	default:
		return " " + string(mustJSON(t, x)) + "\n"
	}
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := range keys {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	return keys
}

// Every loader failure stops before semantic evaluation (§5 step 1, §10 scenario 21).
func TestLoaderFailures(t *testing.T) {
	type tc struct {
		name   string
		mutate func(tr *g1test.Tree)
		code   string
		ref    string
	}
	set := func(m map[string]any, k string, v any) { m[k] = v }
	cases := []tc{
		{"missing policy", func(tr *g1test.Tree) { tr.Request["policy"] = "trusted/none.json" }, CodeFileMissing, "policy"},
		{"missing subject", func(tr *g1test.Tree) { tr.Request["subject"] = "none.json" }, CodeFileMissing, "subject"},
		{"missing change dir", func(tr *g1test.Tree) { tr.Request["change"] = "head/.ai/changes/chg-0009" }, CodeFileMissing, "change"},
		{"unsupported extension", func(tr *g1test.Tree) { tr.Request["checks"] = "checks.txt"; tr.WriteFile("checks.txt", []byte("{}")) }, CodeFormatUnsupported, "checks"},
		{"schema request", func(tr *g1test.Tree) { set(tr.Request, "extra", "x") }, CodeSchemaInvalid, "request"},
		{"schema policy", func(tr *g1test.Tree) { set(tr.Policy, "extra", "x") }, CodeSchemaInvalid, "policy"},
		{"schema change", func(tr *g1test.Tree) { set(tr.Change, "extra", "x") }, CodeSchemaInvalid, "change"},
		{"schema subject", func(tr *g1test.Tree) { delete(tr.Subject, "contentTree") }, CodeSchemaInvalid, "subject"},
		{"schema checks", func(tr *g1test.Tree) { set(tr.Checks, "headTree", "xyz") }, CodeSchemaInvalid, "checks"},
		{"schema attestations", func(tr *g1test.Tree) {
			tr.Attestations = map[string]any{"schemaVersion": "g1-attestations-1", "source": "gh", "entries": "x"}
		}, CodeSchemaInvalid, "attestations"},
		{"version", func(tr *g1test.Tree) { set(tr.Checks, "schemaVersion", "g1-checks-2") }, CodeVersionUnsupported, "checks"},
		{"merge without policyPath", func(tr *g1test.Tree) { delete(tr.Request, "policyPath") }, CodeSchemaInvalid, "request"},
		{"outside repoRoot", func(tr *g1test.Tree) { tr.Request["repoRoot"] = "trusted" }, CodeChangeOutsideRepo, "change"},
		{"dir name differs from changeId", func(tr *g1test.Tree) { set(tr.Change, "changeId", "chg-0002") }, CodeChangeIDMismatch, "change"},
		{"bad policy key", func(tr *g1test.Tree) {
			tr.Policy["approvers"].([]any)[1].(map[string]any)["keys"].([]any)[0].(map[string]any)["publicKey"] = strings.Repeat("A", 42) + "B="
		}, CodePolicyKeyInvalid, "policy"},
		{"change dir not .ai/changes/<id> under repoRoot", func(tr *g1test.Tree) { tr.Request["repoRoot"] = "head/.ai" }, CodeChangeLocation, "change"},
		{"design change dir outside repoRoot", func(tr *g1test.Tree) { tr.Design(); tr.Request["repoRoot"] = "trusted" }, CodeChangeLocation, "change"},
		{"policy inside repoRoot", func(tr *g1test.Tree) { tr.Request["policy"] = "head/" + g1test.PolicyRel }, CodePolicyUntrusted, "request"},
		{"approvals entry with another extension", func(tr *g1test.Tree) {
			tr.AddApproval("notes.txt", []byte("ignored before"))
		}, CodeApprovalEntryInvalid, "approvals/notes.txt"},
		{"approvals entry of another change", func(tr *g1test.Tree) {
			tr.AddApproval("x.json", []byte(`{"schemaVersion":"g1-approval-1","changeId":"chg-0002","gateId":"g-design","decision":"approve",`+
				`"subjectDigest":"`+strings.Repeat("a", 64)+`","policyDigest":"`+strings.Repeat("b", 64)+`","approverId":"ayse","keyId":"k1",`+
				`"issuedAt":"2026-12-09T11:00:00Z","expiresAt":"2026-12-16T11:00:00Z","signature":"`+strings.Repeat("A", 86)+`=="}`))
		}, CodeApprovalEntryInvalid, "approvals/x.json"},
		{"approvals subdirectory", func(tr *g1test.Tree) { tr.WriteFile("head/"+g1test.ChangeRel+"/approvals/sub/a.json", []byte("{}")) },
			CodeApprovalEntryInvalid, "approvals/sub"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr := g1test.New(t)
			c.mutate(tr)
			r := check(t, tr.Write())
			if r.Result != govern.ResultBlocked || len(r.Gates) != 0 || len(r.Findings) == 0 {
				t.Fatalf("not stopped: %s", dump(t, r))
			}
			found := false
			for _, f := range r.Findings {
				found = found || (f.Code == c.code && f.Ref == c.ref)
				if strings.Contains(f.Path, tr.Root) || strings.Contains(f.Ref, tr.Root) {
					t.Fatalf("file system path leaked: %+v", f)
				}
			}
			if !found {
				t.Fatalf("want %s/%s: %s", c.code, c.ref, dump(t, r))
			}
		})
	}
}

func TestLoaderFileFailures(t *testing.T) {
	tr := g1test.New(t)
	req := tr.Write()
	// Oversized policy (D3: 65,536 bytes).
	big := append(append([]byte{}, tr.PolicyBytes...), bytes.Repeat([]byte(" "), MaxDocument)...)
	tr.WriteFile("trusted/policy.json", big)
	requireStop(t, check(t, req), CodeFileTooLarge, "policy")
	// Duplicate key in the change record.
	tr = g1test.New(t)
	req = tr.Write()
	cj := filepath.Join(tr.ChangeDir(), "change.json")
	data, _ := os.ReadFile(cj)
	tr.WriteFile("head/"+g1test.ChangeRel+"/change.json", append([]byte(`{"title":"dup",`), data[1:]...))
	requireStop(t, check(t, req), CodeJSONDuplicate, "change")
	// Two change files.
	tr.WriteFile("head/"+g1test.ChangeRel+"/change.json", data)
	tr.WriteFile("head/"+g1test.ChangeRel+"/change.yaml", []byte("schemaVersion: g1-change-1\n"))
	requireStop(t, check(t, req), CodeChangeAmbiguous, "change")
	// No change file.
	os.Remove(filepath.Join(tr.ChangeDir(), "change.yaml"))
	os.Remove(cj)
	requireStop(t, check(t, req), CodeFileMissing, "change")
	// Oversized deliverable.
	tr = g1test.New(t)
	tr.Deliverables["design.md"] = strings.Repeat("x", MaxDeliverable+1)
	requireStop(t, check(t, tr.Write()), CodeFileTooLarge, "deliverable:design")
	// A subject listing 20,000 paths loads (1 MiB limit, schema maxItems 20000).
	tr = g1test.New(t)
	var paths []any
	for i := 0; i < 20000; i++ {
		paths = append(paths, map[string]any{"status": "M", "path": "src/p" + strings.Repeat("0", 5-len(itoa(i))) + itoa(i) + ".go"})
	}
	tr.Subject["changedPaths"] = paths
	r := check(t, tr.Write())
	if len(r.Risk.Paths) != 20000 {
		t.Fatalf("large subject: %v", r.Codes)
	}
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func requireStop(t *testing.T, r govern.Result, code, ref string) {
	t.Helper()
	if len(r.Gates) != 0 || len(r.Findings) != 1 || r.Findings[0].Code != code || r.Findings[0].Ref != ref {
		t.Fatalf("want stop %s/%s: %s", code, ref, dump(t, r))
	}
}

// §10 scenario 21: a schema-invalid document hides every semantic finding, here a stale policy digest.
func TestSchemaInvalidNeverEvaluated(t *testing.T) {
	tr := g1test.New(t)
	tr.Change["policy"].(map[string]any)["sha256"] = strings.Repeat("e", 64)
	tr.Change["unknown"] = true
	r := check(t, tr.Write())
	requireCodes(t, r, CodeSchemaInvalid)
	if len(r.Gates) != 0 || r.Risk.Tier != "" {
		t.Fatalf("semantic evaluation ran: %s", dump(t, r))
	}
}

// A malformed approval file is a notice and does not count; the rest of the request still evaluates.
func TestMalformedApprovalNotCounted(t *testing.T) {
	tr := g1test.New(t)
	tr.Design()
	req := tr.Write()
	tr.AddApproval("bad.json", []byte(`{"schemaVersion":"g1-approval-1","gateId":"g-design"}`))
	tr.AddApproval("dup.json", []byte(`{"a":1,"a":2}`))
	tr.AddApproval("notes.txt", []byte("ignored"))
	r := check(t, req)
	requireCodes(t, r, govern.CodeGateApprovalsMissing)
	if !hasNotice(r, authority.CodeMalformedField, "approvals/bad.json") || !hasNotice(r, authority.CodeMalformedField, "approvals/dup.json") || len(r.Notices) != 2 {
		t.Fatalf("notices: %s", dump(t, r))
	}
}

// §10 scenario 3: a key added only to the policy copy in the change's own checkout is unknown.
func TestTamperedPolicyCopyNotUsed(t *testing.T) {
	tr := g1test.New(t)
	tr.Design()
	tr.HeadPolicy = g1test.Policy(t)
	ayse := tr.HeadPolicy["approvers"].([]any)[0].(map[string]any)
	ayse["keys"] = append(ayse["keys"].([]any), map[string]any{"keyId": "k2", "algorithm": "ed25519", "publicKey": g1test.PublicB64("mallory")})
	req := tr.Write()
	rep, _ := Subjects(req, OSFS{})
	st := authority.Statement{SchemaVersion: authority.SchemaVersion, ChangeID: g1test.ChangeID, GateID: "g-design", Decision: "approve",
		SubjectDigest: rep.Gates[0].SubjectDigest, PolicyDigest: rep.PolicyDigest, ApproverID: "ayse", KeyID: "k2",
		IssuedAt: "2026-12-09T09:00:00Z", ExpiresAt: "2026-12-16T09:00:00Z", Reason: "Reviewed"}
	sig, err := authority.Sign(g1test.Key("mallory"), st)
	if err != nil {
		t.Fatal(err)
	}
	tr.AddApproval("forged.json", mustJSON(t, approvalDoc(st, sig)))
	r := check(t, req)
	requireCodes(t, r, govern.CodeGateApprovalsMissing)
	if !hasNotice(r, authority.CodeUnknownKey, "approvals/forged.json") {
		t.Fatalf("forged approval: %s", dump(t, r))
	}
	// The signing tool refuses the same key too.
	_, fs, _ := SignApproval(tr.SignRequest("g-design", "ayse", "mallory", map[string]any{"keyId": "k2"}), OSFS{})
	if len(fs) != 1 || fs[0].Code != CodeSignKeyUnknown {
		t.Fatalf("sign with untrusted key: %v", fs)
	}
}

func approvalDoc(st authority.Statement, sig []byte) *Approval {
	return &Approval{SchemaVersion: st.SchemaVersion, ChangeID: st.ChangeID, GateID: st.GateID, Decision: st.Decision,
		SubjectDigest: st.SubjectDigest, PolicyDigest: st.PolicyDigest, ApproverID: st.ApproverID, KeyID: st.KeyID,
		IssuedAt: st.IssuedAt, ExpiresAt: st.ExpiresAt, Reason: st.Reason, Signature: base64.StdEncoding.EncodeToString(sig)}
}

// §10 scenario 17: an expired approval and one not yet valid do not count.
func TestApprovalValidityWindow(t *testing.T) {
	for _, c := range []struct{ now, code string }{
		{"2026-12-16T11:00:00Z", authority.CodeExpired},
		{"2026-12-09T10:59:59Z", authority.CodeNotYetValid},
	} {
		tr := g1test.New(t)
		tr.Design()
		req := tr.Write()
		sign(t, tr, "g-design", "ayse")
		requireCodes(t, check(t, req))
		tr.Request["now"] = c.now
		tr.Write()
		r := check(t, req)
		requireCodes(t, r, govern.CodeGateApprovalsMissing)
		if !hasNotice(r, c.code, "approvals/g-design-ayse.json") {
			t.Fatalf("%s: %s", c.code, dump(t, r))
		}
	}
}

func TestAttestedApprovalCounts(t *testing.T) {
	tr := g1test.New(t)
	tr.Design()
	req := tr.Write()
	rep, _ := Subjects(req, OSFS{})
	tr.Attestations = map[string]any{"schemaVersion": "g1-attestations-1", "source": "github-pull-request-reviews", "entries": []any{
		map[string]any{"platformId": "github:ayse", "changeId": g1test.ChangeID, "gateId": "g-design", "decision": "approve",
			"subjectDigest": rep.Gates[0].SubjectDigest, "policyDigest": rep.PolicyDigest, "issuedAt": "2026-12-09T09:00:00Z", "reason": "Reviewed in the pull request"},
	}}
	tr.Write()
	requireCodes(t, check(t, req))
}

func TestSignRefusals(t *testing.T) {
	tr := g1test.New(t)
	tr.Write()
	cases := []struct {
		name           string
		gate, approver string
		key            string
		extra          map[string]any
		code           string
		writeBrokenKey bool
		missingKeyFile bool
	}{
		{name: "unknown approver", gate: "g-design", approver: "mallory", code: CodeSignApproverUnknown},
		{name: "unknown key id", gate: "g-design", approver: "ayse", extra: map[string]any{"keyId": "k9"}, code: CodeSignKeyUnknown},
		{name: "unknown gate", gate: "g-nope", approver: "ayse", code: CodeSignGateUnknown},
		{name: "key mismatch", gate: "g-design", approver: "ayse", key: "burak", code: CodeSignKeyMismatch},
		{name: "decision", gate: "g-design", approver: "ayse", extra: map[string]any{"decision": "maybe"}, code: CodeSchemaInvalid},
		{name: "window", gate: "g-design", approver: "ayse", extra: map[string]any{"expiresAt": "2026-12-09T10:00:00Z"}, code: CodeSignStatement},
		{name: "key unreadable", gate: "g-design", approver: "ayse", extra: map[string]any{"keyFile": "keys/none.pem"}, code: CodeSignKeyUnreadable},
		{name: "key not PEM", gate: "g-design", approver: "ayse", extra: map[string]any{"keyFile": "subject.json"}, code: CodeSignKeyUnreadable},
	}
	secret := base64.StdEncoding.EncodeToString(g1test.Key("ayse").Seed())
	for _, c := range cases {
		a, fs, err := SignApproval(tr.SignRequest(c.gate, c.approver, c.key, c.extra), OSFS{})
		if err != nil || a != nil || len(fs) == 0 {
			t.Fatalf("%s: %v %v %v", c.name, a, fs, err)
		}
		found := false
		for _, f := range fs {
			found = found || f.Code == c.code
		}
		if !found {
			t.Fatalf("%s: %v, want %s", c.name, fs, c.code)
		}
		if strings.Contains(dump(t, fs), secret) {
			t.Fatalf("%s: key material in findings", c.name)
		}
	}
	// A request that does not load is refused with its loader findings.
	tr.Request["policy"] = "trusted/none.json"
	tr.WriteFile("request.json", mustJSON(t, tr.Request))
	_, fs, _ := SignApproval(tr.SignRequest("g-design", "ayse", "", nil), OSFS{})
	if len(fs) != 1 || fs[0].Code != CodeFileMissing {
		t.Fatalf("broken request: %v", fs)
	}
}

func TestSignedDocumentVerifies(t *testing.T) {
	tr := g1test.New(t)
	tr.Write()
	a, fs, err := SignApproval(tr.SignRequest("g-final", "ayse", "", map[string]any{"decision": "reject"}), OSFS{})
	if err != nil || len(fs) != 0 {
		t.Fatal(fs, err)
	}
	b, _ := a.Marshal()
	want := `{"schemaVersion":"g1-approval-1","changeId":"chg-0001","gateId":"g-final","decision":"reject","subjectDigest":"`
	if !strings.HasPrefix(string(b), want) || bytes.Contains(b, []byte("\n")) {
		t.Fatalf("document %s", b)
	}
	sig, _ := base64.StdEncoding.DecodeString(a.Signature)
	st := authority.Statement{SchemaVersion: a.SchemaVersion, ChangeID: a.ChangeID, GateID: a.GateID, Decision: a.Decision,
		SubjectDigest: a.SubjectDigest, PolicyDigest: a.PolicyDigest, ApproverID: a.ApproverID, KeyID: a.KeyID, IssuedAt: a.IssuedAt, ExpiresAt: a.ExpiresAt, Reason: a.Reason}
	if !ed25519.Verify(g1test.Key("ayse").Public().(ed25519.PublicKey), st.Bytes(), sig) {
		t.Fatal("signature does not verify")
	}
	// A current reject blocks the final gate.
	tr.AddApproval("reject.json", b)
	r := check(t, tr.Path("request.json"))
	found := false
	for _, c := range r.Codes {
		found = found || c == govern.CodeGateRejected
	}
	if !found {
		t.Fatalf("reject: %s", dump(t, r))
	}
}

// A deliverable reached through a link is treated as absent (STG-DELIVERABLE-MISSING).
func TestDeliverableLinkRefused(t *testing.T) {
	tr := g1test.New(t)
	tr.Design()
	tr.Write()
	outside := tr.Path("outside.md")
	os.WriteFile(outside, []byte("# Design\n"), 0o644)
	link := filepath.Join(tr.ChangeDir(), "linked.md")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	stages := tr.Change["stages"].([]any)
	stages[0].(map[string]any)["deliverable"] = map[string]any{"path": "linked.md", "sha256": g1test.Digest([]byte("# Design\n"))}
	r := check(t, tr.Write())
	found := false
	for _, f := range r.Findings {
		found = found || (f.Code == govern.CodeStgDeliverableMissing && f.Stage == "design")
	}
	if !found {
		t.Fatalf("link followed: %s", dump(t, r))
	}
}

func TestAdapterDigest(t *testing.T) {
	d := strings.Repeat("ab", 32)
	for in, want := range map[string]string{
		"aip-policy-digest: " + d + "\n":                                                  d,
		"# Title\n<!-- aip-policy-digest: " + d + " -->\r\n":                              d,
		"  ## aip-policy-digest: " + d + "  \n":                                           d,
		"x\naip-policy-digest: " + d + "\naip-policy-digest: " + strings.Repeat("cd", 32): d,
		"aip-policy-digest: " + strings.ToUpper(d):                                        "",
		"text aip-policy-digest: " + d:                                                    "",
		"aip-policy-digest:  " + d:                                                        "",
		"aip-policy-digest: " + d[:63]:                                                    "",
		"":                                                                                "",
	} {
		if got := AdapterDigest([]byte(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	// A stale adapter blocks a merge (§10 scenario 20); a missing one does not.
	tr := g1test.New(t)
	tr.Adapter = func(string) string { return "aip-policy-digest: " + d + "\n" }
	r := check(t, tr.Write())
	found := false
	for _, c := range r.Codes {
		found = found || c == govern.CodeAdpStale
	}
	if !found {
		t.Fatalf("stale adapter: %v", r.Codes)
	}
}

func TestDecodeStrict(t *testing.T) {
	deep := strings.Repeat("[", 17) + strings.Repeat("]", 17)
	for in, want := range map[string]string{
		`{"a":1}`:                 "",
		`{"a":-9007199254740991}`: "",
		`{"a":1,"a":2}`:           CodeJSONDuplicate,
		`{"a":1,"` + string(rune(92)) + `u0061":2}`: CodeJSONDuplicate,
		`{"a":1} x`:              CodeJSONTrailing,
		`{"a":1}{}`:              CodeJSONTrailing,
		`{"a":1.5}`:              CodeJSONNumber,
		`{"a":1e3}`:              CodeJSONNumber,
		`{"a":9007199254740992}`: CodeJSONNumber,
		`{"a":-0.0}`:             CodeJSONNumber,
		"{\"a\":\"\xff\"}":       CodeJSONUTF8,
		deep:                     CodeJSONDepth,
		strings.Repeat("[", 16) + strings.Repeat("]", 16): "",
		`{"a":}`:         CodeJSONSyntax,
		"\xef\xbb\xbf{}": CodeJSONSyntax,
		``:               CodeJSONSyntax,
	} {
		if _, got := decodeStrict([]byte(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	v, _ := decodeStrict([]byte(`{"n":42,"s":"x","b":true,"z":null,"l":[1]}`))
	m := v.(map[string]any)
	if m["n"] != int64(42) || m["s"] != "x" || m["b"] != true || m["z"] != nil || m["l"].([]any)[0] != int64(1) {
		t.Fatalf("model %#v", m)
	}
}

func TestConfinedRel(t *testing.T) {
	for p, ok := range map[string]bool{"a.md": true, "a/b.md": true, "": false, "/a": false, "a/../b": false, "./a": false,
		"a//b": false, `a\b`: false, "c:x": false, "a/.": false} {
		if confinedRel(p) != ok {
			t.Errorf("%q", p)
		}
	}
	dir := t.TempDir()
	if _, err := (OSFS{}).ReadFileBeneath(dir, "../x", 10); err != ErrBadPath {
		t.Fatalf("escape: %v", err)
	}
}
