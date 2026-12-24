package e2e

// Policy layers (G1 §2.6) and change record reuse (§5 step 4) end to end.

import (
	"strings"
	"testing"
)

const orgLayer = "org/aip-organization.yaml"

// organizationLayer derives an organization layer from a repository policy text: another policy id and
// no approvers (people are left to the lower layer); every other requirement is the same.
func organizationLayer(t *testing.T, policy string) string {
	t.Helper()
	p := mustReplace(t, policy, "\npolicyId: acme-governance\n", "\npolicyId: acme-organization\n")
	i, j := strings.Index(p, "\napprovers:\n"), strings.Index(p, "\nadapters:")
	if i < 0 || j < i {
		t.Fatal("policy text: approvers or adapters not found")
	}
	return p[:i] + "\napprovers: []\n" + p[j:]
}

// withLayer writes the organization layer outside the head checkout and names it in the request.
func withLayer(r *Repo, layer string) {
	r.writeFile(orgLayer, []byte(layer))
	r.MutRequest = func(m map[string]any) { m["parentPolicies"] = []any{orgLayer} }
}

func TestPolicyLayers(t *testing.T) {
	t.Run("organization layer and the template as repository layer", func(t *testing.T) {
		r := scenario(t, "medium", agent)
		withLayer(r, organizationLayer(t, r.Policy))
		r.ApprovePlan(plan("medium"))
		v := r.Check()
		wantPass(t, v)
		if l := v.Res.PolicyLayers; len(l) != 2 || l[0].PolicyID != "acme-organization" || l[0].SHA256 != digest(organizationLayer(t, r.Policy)) ||
			l[1].PolicyID != "acme-governance" || l[1].SHA256 != digest(r.Policy) {
			t.Fatalf("policyLayers %+v", l)
		}
		// The final approval is tied to the layer set: another organization layer makes it stale.
		withLayer(r, mustReplace(t, organizationLayer(t, r.Policy), "\nrevision: 1\n", "\nrevision: 2\n"))
		v = r.Check()
		wantBlocked(t, v, "GATE-APPROVALS-MISSING")
		wantNotice(t, v, "AUTH-STALE-SUBJECT", "g-final")
	})
	t.Run("weakened repository policy", func(t *testing.T) {
		r := scenario(t, "medium", agent)
		withLayer(r, organizationLayer(t, r.Policy))
		r.Policy = mustReplace(t, r.Policy, "  - \".claude/\"\n", "")
		v := r.Check()
		wantStopped(t, v, "POL-LAYER-WEAKENED")
		if len(v.Res.Findings) != 1 || v.Res.Findings[0].Ref != "layer:0/protectedPaths:.claude/" {
			t.Fatalf("findings %+v", v.Res.Findings)
		}
	})
	t.Run("parent layer inside the change's checkout", func(t *testing.T) {
		r := scenario(t, "medium", agent)
		r.Head[orgLayer] = organizationLayer(t, r.Policy)
		r.MutRequest = func(m map[string]any) { m["parentPolicies"] = []any{"head/" + orgLayer} }
		wantStopped(t, r.Check(), "IN-POLICY-UNTRUSTED")
	})
}

// §5 step 4: a pull request reusing an already merged change record (its change file is on the base)
// cannot reuse that record's analysis and design approvals for new code.
func TestChangeRecordReuse(t *testing.T) {
	r := approved(t, "medium", agent, func(r *Repo) {
		f := r.ChangeDir() + "/" + r.ChangeFile
		r.Base[f] = r.HeadFiles()[f]
	})
	v := r.Check()
	wantBlocked(t, v, "CHG-RECORD-NOT-NEW")
	for _, c := range v.Res.Codes {
		if c != "CHG-RECORD-NOT-NEW" {
			t.Fatalf("only the reuse should block, got %s:\n%s", c, v.Out)
		}
	}
}
