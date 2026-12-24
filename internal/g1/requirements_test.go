package g1

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/authority"
	"github.com/barisakdas/aip/internal/g1/g1test"
	"github.com/barisakdas/aip/internal/govern"
)

// organization is a parent layer equal to the default policy apart from its id and its approvers,
// which it leaves to the lower layer.
func organization(t *testing.T) map[string]any {
	p := g1test.Policy(t)
	p["policyId"] = "acme-org"
	p["approvers"] = []any{}
	return p
}

func finalSubject(t *testing.T, req string) string {
	t.Helper()
	rep, err := Subjects(req, OSFS{})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range rep.Gates {
		if g.GateID == "g-final" {
			return g.SubjectDigest
		}
	}
	t.Fatalf("no final subject: %s", dump(t, rep))
	return ""
}

// §2.6 through the loader: parent layers are read, listed, bound by the final gate and compared with
// the effective policy; a weakening, a schema-invalid parent and (merge phase) a parent inside repoRoot
// stop evaluation.
func TestParentPolicyLayers(t *testing.T) {
	tr := g1test.New(t)
	req := tr.Write()
	plain := finalSubject(t, req)

	org := mustJSON(t, organization(t))
	tr.WriteFile("org/policy.json", org)
	tr.Request["parentPolicies"] = []any{"org/policy.json"}
	tr.Write()
	l, fs, err := Load(req, OSFS{})
	if err != nil || len(fs) != 0 || len(l.Input.Parents) != 1 || l.Input.Parents[0].SHA256 != g1test.Digest(org) ||
		l.Input.Parents[0].Policy.PolicyID != "acme-org" {
		t.Fatalf("load: %v %v %+v", fs, err, l.Input.Parents)
	}
	r := check(t, req)
	requireCodes(t, r, govern.CodeGateApprovalsMissing, govern.CodeStgDependencyBlocked)
	want := []govern.PolicyLayer{{PolicyID: "acme-org", Revision: 1, SHA256: g1test.Digest(org)},
		{PolicyID: "acme", Revision: 1, SHA256: g1test.Digest(tr.PolicyBytes)}}
	if dump(t, r.PolicyLayers) != dump(t, want) {
		t.Fatalf("policyLayers %s", dump(t, r.PolicyLayers))
	}
	if layered := finalSubject(t, req); layered == plain {
		t.Fatal("the final subject does not bind the parent layer")
	}
	for _, ga := range [][2]string{{"g-design", "ayse"}, {"g-review", "burak"}, {"g-final", "ayse"}} {
		sign(t, tr, ga[0], ga[1])
	}
	requireCodes(t, check(t, req))

	// Weakened: the organization protects infra/, the repository policy does not.
	weak := organization(t)
	weak["protectedPaths"] = []any{".github/workflows/", "infra/"}
	tr.WriteFile("org/policy.json", mustJSON(t, weak))
	r = check(t, req)
	requireCodes(t, r, govern.CodePolLayerWeakened)
	if len(r.Gates) != 0 || len(r.Findings) != 1 || r.Findings[0].Ref != "layer:0/protectedPaths:infra/" {
		t.Fatalf("weakened: %s", dump(t, r))
	}
	if rep, _ := Subjects(req, OSFS{}); len(rep.Gates) != 0 || rep.Brief != nil || len(rep.Findings) != 1 {
		t.Fatalf("subject on a weakened layer: %s", dump(t, rep))
	}

	// A schema-invalid or missing parent stops loading and names the layer.
	bad := organization(t)
	bad["bogus"] = true
	tr.WriteFile("org/policy.json", mustJSON(t, bad))
	requireStop(t, check(t, req), CodeSchemaInvalid, "policy-layer:0")
	tr.Request["parentPolicies"] = []any{"org/policy.json", "org/missing.json"}
	tr.WriteFile("org/policy.json", org)
	tr.Write()
	requireStop(t, check(t, req), CodeFileMissing, "policy-layer:1")

	// A parent inside repoRoot is not trusted in merge phase; design phase has no such rule.
	tr.WriteFile("head/org.json", org)
	tr.Request["parentPolicies"] = []any{"head/org.json"}
	tr.Write()
	r = check(t, req)
	requireStop(t, r, CodePolicyUntrusted, "request")
	if r.Findings[0].Path != "/parentPolicies/0" {
		t.Fatalf("untrusted parent: %s", dump(t, r))
	}
	tr.Design()
	tr.Write()
	if r := check(t, req); len(r.Gates) == 0 {
		t.Fatalf("design phase parent inside repoRoot: %s", dump(t, r))
	}
}

func TestConflictingParentPoliciesAndFinalApprovalRefresh(t *testing.T) {
	tr := g1test.New(t)
	org := organization(t)
	domain := organization(t)
	domain["policyId"] = "acme-domain"
	tr.WriteFile("org/policy.json", mustJSON(t, org))
	tr.WriteFile("domain/policy.json", mustJSON(t, domain))
	tr.Request["parentPolicies"] = []any{"org/policy.json", "domain/policy.json"}
	req := tr.Write()
	sign(t, tr, "g-design", "ayse")
	sign(t, tr, "g-review", "burak")
	sign(t, tr, "g-final", "ayse")
	requireCodes(t, check(t, req))

	// Both parents are schema-valid. The same source requires different transports,
	// and the effective policy cannot preserve both definitions.
	source := domain["sources"].([]any)[0].(map[string]any)
	source["transport"] = "manual"
	tr.WriteFile("domain/policy.json", mustJSON(t, domain))
	r := check(t, req)
	requireCodes(t, r, govern.CodePolLayerWeakened)
	if len(r.Gates) != 0 || len(r.Findings) != 1 || r.Findings[0].Ref != "layer:1/source:arch-std" {
		t.Fatalf("conflicting parent policy: %s", dump(t, r))
	}
	report, err := Subjects(req, OSFS{})
	if err != nil || len(report.Gates) != 0 || len(report.Findings) != 1 || report.Findings[0].Code != govern.CodePolLayerWeakened {
		t.Fatalf("subject under conflicting parent policies: %v %s", err, dump(t, report))
	}

	// The owner resolves the conflict in a new domain revision. The prior final
	// approval still binds the previous parent digest.
	source["transport"] = "mcp"
	domain["revision"] = 2
	tr.WriteFile("domain/policy.json", mustJSON(t, domain))
	r = check(t, req)
	requireCodes(t, r, govern.CodeGateApprovalsMissing)
	if !hasNotice(r, govern.CodeAuthStaleSubject, "approvals/g-final-ayse.json") {
		t.Fatalf("old final approval after parent revision: %s", dump(t, r))
	}
	sign(t, tr, "g-final", "ayse")
	requireCodes(t, check(t, req))
}

// R2: the reason is required, bounded, free of control characters and signed.
func TestApprovalReason(t *testing.T) {
	tr := g1test.New(t)
	tr.Design()
	req := tr.Write()
	for name, extra := range map[string]map[string]any{
		"missing":          {"reason": nil},
		"reject missing":   {"reason": nil, "decision": "reject"},
		"empty":            {"reason": ""},
		"control":          {"reason": "ok\nissuedAt"},
		"too long":         {"reason": strings.Repeat("r", authority.MaxReason+1)},
		"escape character": {"reason": "ok\x1b[2J"},
	} {
		a, fs, err := SignApproval(tr.SignRequest("g-design", "ayse", "", extra), OSFS{})
		if err != nil || a != nil || len(fs) == 0 || fs[0].Code != CodeSchemaInvalid || fs[0].Ref != "sign-request" {
			t.Fatalf("%s: %v %v %v", name, a, fs, err)
		}
	}
	a, fs, err := SignApproval(tr.SignRequest("g-design", "ayse", "", map[string]any{"reason": strings.Repeat("ü", authority.MaxReason)}), OSFS{})
	if err != nil || len(fs) != 0 || a.Reason != strings.Repeat("ü", authority.MaxReason) {
		t.Fatalf("500 characters: %v %v", fs, err)
	}
	doc, _ := a.Marshal()
	if len(doc) > MaxApprovalFile {
		t.Fatalf("a maximal approval (%d bytes) exceeds MaxApprovalFile", len(doc))
	}

	// The reason is signed: editing it afterwards breaks the signature.
	tr.AddApproval("g-design.json", doc)
	requireCodes(t, check(t, req))
	var m map[string]any
	if err := json.Unmarshal(doc, &m); err != nil {
		t.Fatal(err)
	}
	m["reason"] = "Approved without reading"
	tr.AddApproval("g-design.json", mustJSON(t, m))
	r := check(t, req)
	requireCodes(t, r, govern.CodeGateApprovalsMissing)
	if !hasNotice(r, authority.CodeBadSignature, "approvals/g-design.json") {
		t.Fatalf("edited reason: %s", dump(t, r))
	}

	// Merge phase: an approval without a reason is not an approval document.
	delete(m, "reason")
	tr = g1test.New(t)
	req = tr.Write()
	tr.AddApproval("g-design.json", mustJSON(t, m))
	requireStop(t, check(t, req), CodeApprovalEntryInvalid, "approvals/g-design.json")
}

// R3: the brief shows the computed risk and every assumption, built from the loaded inputs only.
func TestSubjectBrief(t *testing.T) {
	tr := g1test.New(t)
	tr.Change["decisions"] = []any{
		map[string]any{"id": "d1", "kind": "decision", "stage": "design", "text": "Export as CSV", "status": "accepted",
			"resolvedBy": map[string]any{"kind": "human", "id": "mehmet"}, "resolution": "CSV"},
		map[string]any{"id": "d2", "kind": "assumption", "stage": "design", "text": "Orders fit in memory", "status": "open"},
	}
	req := tr.Write()
	rep, err := Subjects(req, OSFS{})
	if err != nil || rep.Brief == nil {
		t.Fatalf("brief: %v %s", err, dump(t, rep))
	}
	b := rep.Brief
	if b.Tier != govern.TierMedium || b.PolicyChange || len(b.Paths) != 3 || b.PathsOmitted != 0 {
		t.Fatalf("risk part: %s", dump(t, b))
	}
	design := b.Stages[0]
	if len(b.Stages) != 3 || design.Stage != "design" || design.Persona != "architect" || design.Producer.Tool != "claude-code" ||
		design.Deliverable.SHA256 != g1test.Digest([]byte(tr.Deliverables["design.md"])) || dump(t, design.Sources) != `[{"sourceId":"arch-std","version":"v1"}]` {
		t.Fatalf("stages: %s", dump(t, b.Stages))
	}
	if len(b.Decisions) != 2 || b.Decisions[0].ID != "d2" || b.Decisions[1].ResolvedBy.ID != "mehmet" || b.Decisions[1].Resolution != "CSV" {
		t.Fatalf("decisions (open first): %s", dump(t, b.Decisions))
	}
	if dump(t, b.Checks) != `[{"checkId":"unit-tests","outcome":"passed","stages":["implementation"]}]` {
		t.Fatalf("checks: %s", dump(t, b.Checks))
	}
	// Display only: the gates are exactly the verdict's.
	r := check(t, req)
	if len(b.Gates) != len(r.Gates) {
		t.Fatalf("gates: %s", dump(t, b.Gates))
	}
	for i, g := range r.Gates {
		if bg := b.Gates[i]; bg.GateID != g.GateID || bg.Mode != g.Mode || bg.Approvals != g.Approvals || bg.Required != g.Required {
			t.Fatalf("gate %d: %+v vs %+v", i, bg, g)
		}
	}

	// A missing check and a missing deliverable are shown as such.
	tr.Checks["results"] = []any{}
	tr.Write()
	if rep, _ := Subjects(req, OSFS{}); rep.Brief.Checks[0].Outcome != OutcomeMissing {
		t.Fatalf("missing check: %s", dump(t, rep.Brief.Checks))
	}

	// The path listing is capped.
	paths := tr.Subject["changedPaths"].([]any)
	for i := range 250 {
		paths = append(paths, map[string]any{"status": "A", "path": fmt.Sprintf("src/gen/f%03d.go", i)})
	}
	tr.Subject["changedPaths"] = paths
	tr.Write()
	rep, _ = Subjects(req, OSFS{})
	if len(rep.Brief.Paths) != MaxBriefPaths || rep.Brief.PathsOmitted != 53 {
		t.Fatalf("cap: %d listed, %d omitted", len(rep.Brief.Paths), rep.Brief.PathsOmitted)
	}

	// Design phase prints what is known: no diff, no check results.
	tr = g1test.New(t)
	tr.Design()
	req = tr.Write()
	rep, _ = Subjects(req, OSFS{})
	if rep.Brief == nil || len(rep.Brief.Paths) != 0 || dump(t, rep.Brief.Checks) != `[{"checkId":"unit-tests","outcome":"not-supplied","stages":["implementation"]}]` {
		t.Fatalf("design brief: %s", dump(t, rep.Brief))
	}

	// No brief for a policy that breaks a floor.
	tr.Policy["finalGate"].(map[string]any)["minApprovals"] = map[string]any{"low": 0, "medium": 1, "high": 1}
	tr.Write()
	if rep, _ := Subjects(req, OSFS{}); rep.Brief != nil {
		t.Fatalf("brief on an invalid policy: %s", dump(t, rep))
	}
}
