package g1

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/g1/g1test"
	"github.com/barisakdas/aip/internal/govern"
)

func TestProposedPolicyPreflight(t *testing.T) {
	tr := g1test.New(t)
	write := func(name string, document map[string]any) PolicyFilePin {
		t.Helper()
		data := mustJSON(t, document)
		tr.WriteFile(name, data)
		return PolicyFilePin{File: filepath.Join(tr.Root, name), SHA256: g1test.Digest(data)}
	}
	candidate := g1test.Policy(t)
	candidate["revision"] = 2
	proposed := write("proposed.json", candidate)
	org := write("org.json", organization(t))
	domainDoc := organization(t)
	domainDoc["policyId"] = "acme-domain"
	domain := write("domain.json", domainDoc)

	t.Run("valid policy lists the exact layer pins in order", func(t *testing.T) {
		report, err := CheckProposedPolicy(g1test.PolicyRel, proposed, []PolicyFilePin{org, domain}, OSFS{})
		want := []govern.PolicyLayer{
			{PolicyID: "acme-org", Revision: 1, SHA256: org.SHA256},
			{PolicyID: "acme-domain", Revision: 1, SHA256: domain.SHA256},
			{PolicyID: "acme", Revision: 2, SHA256: proposed.SHA256},
		}
		if err != nil || report.Result != "valid" || len(report.Findings) != 0 ||
			dump(t, report.Layers) != dump(t, want) {
			t.Fatalf("preflight: %v %s", err, dump(t, report))
		}
	})

	t.Run("invalid input stops before reporting valid layers", func(t *testing.T) {
		invalidCandidate := g1test.Policy(t)
		invalidCandidate["unrecognized"] = true
		badSchema := write("candidate-schema.json", invalidCandidate)
		missing := PolicyFilePin{File: filepath.Join(tr.Root, "missing.json"), SHA256: domain.SHA256}
		wrongCandidate := PolicyFilePin{File: proposed.File, SHA256: strings.Repeat("0", 64)}
		wrongParent := PolicyFilePin{File: domain.File, SHA256: strings.Repeat("0", 64)}
		for _, tc := range []struct {
			name      string
			candidate PolicyFilePin
			parents   []PolicyFilePin
			code, ref string
		}{
			{"no parents", proposed, nil, govern.CodeInLayerInvalid, "parentPolicies"},
			{"missing parent", proposed, []PolicyFilePin{org, missing}, CodeFileMissing, "policy-layer:1"},
			{"parent digest", proposed, []PolicyFilePin{org, wrongParent}, codePolicyPinMismatch, "policy-layer:1"},
			{"candidate digest", wrongCandidate, []PolicyFilePin{org}, codePolicyPinMismatch, "policy"},
			{"candidate schema", badSchema, []PolicyFilePin{org}, CodeSchemaInvalid, "policy"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				report, err := CheckProposedPolicy(g1test.PolicyRel, tc.candidate, tc.parents, OSFS{})
				if err != nil || report.Result != "blocked" || len(report.Layers) != 0 ||
					len(report.Findings) != 1 || report.Findings[0].Code != tc.code || report.Findings[0].Ref != tc.ref {
					t.Fatalf("preflight: %v %s", err, dump(t, report))
				}
			})
		}
	})

	t.Run("candidate still needs the protocol floors", func(t *testing.T) {
		bad := g1test.Policy(t)
		bad["approvers"] = []any{}
		report, err := CheckProposedPolicy(g1test.PolicyRel, write("candidate-floor.json", bad), []PolicyFilePin{org}, OSFS{})
		if err != nil || report.Result != "blocked" || len(report.Findings) == 0 ||
			!strings.HasPrefix(report.Findings[0].Code, "POL-FLOOR-") {
			t.Fatalf("preflight: %v %s", err, dump(t, report))
		}
	})

	t.Run("a conflict with either pinned parent blocks", func(t *testing.T) {
		other := organization(t)
		other["policyId"] = "acme-other"
		other["sources"].([]any)[0].(map[string]any)["transport"] = "manual"
		conflicting := write("conflict.json", other)
		report, err := CheckProposedPolicy(g1test.PolicyRel, proposed, []PolicyFilePin{org, conflicting}, OSFS{})
		if err != nil || report.Result != "blocked" || len(report.Findings) != 1 ||
			report.Findings[0].Code != govern.CodePolLayerWeakened || report.Findings[0].Ref != "layer:1/source:arch-std" {
			t.Fatalf("preflight: %v %s", err, dump(t, report))
		}
	})
}
