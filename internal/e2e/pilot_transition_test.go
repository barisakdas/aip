package e2e

import (
	"strings"
	"testing"
)

// All identities and signatures here are synthetic. The old policy must authorize
// the handover. Newly enrolled identities can sign only after it takes effect.
func TestPilotAuthorityHandover(t *testing.T) {
	old := companyPolicy(t)
	next := mustReplace(t, old, "\nrevision: 1\n", "\nrevision: 2\n")
	next = strings.ReplaceAll(next, "approver-one", "new-owner")
	next = mustReplace(t, next, pub64("approver-one"), pub64("new-owner"))

	transition := newRepo(t, "authority-handover", old, agent)
	transition.Head[policyRel] = next
	for _, a := range adapterFiles {
		transition.Head[a[1]] = adapterText(t, a[0], digest(next))
	}
	expectUnknown := func(r *Repo, id string) {
		t.Helper()
		rc, out := r.SignRaw("g-final", id, SignOpt{})
		if rc != 4 || !strings.Contains(out, "SIGN-APPROVER-UNKNOWN") {
			t.Fatalf("expected unknown signer %s, exit %d: %s", id, rc, out)
		}
	}
	expectUnknown(transition, "new-owner")
	p := plan("high")
	p["g-final"] = []string{"approver-two", "approver-three"}
	transition.ApprovePlan(p)
	wantBlocked(t, transition.Check(), "GATE-POLICY-OWNER-MISSING")
	transition.Approve("g-final", "approver-one")
	wantPass(t, transition.Check())

	// Apply the authorized bytes as a new trusted base. No remote merge is simulated.
	open := approved(t, "medium", agent, nil)
	wantPass(t, open.Check())
	open.Change["policy"].(map[string]any)["sha256"] = digest(old)
	open.Policy = next
	wantBlocked(t, open.Check(), "CHG-POLICY-STALE", "ADP-STALE")

	fresh := newRepo(t, "post-handover", next, agent)
	fresh.Change["policy"].(map[string]any)["revision"] = 2
	fresh.Head["src/orders/export.go"] = "package orders\n"
	expectUnknown(fresh, "approver-one")
	q := plan("medium")
	q["g-analysis"] = []string{"new-owner"}
	q["g-final"] = []string{"new-owner"}
	fresh.ApprovePlan(q)
	wantPass(t, fresh.Check())
	fresh.Actors = append(fresh.Actors, "github:new-owner")
	v := fresh.Check()
	wantBlocked(t, v, "GATE-APPROVALS-MISSING")
	wantNotice(t, v, "SOD-APPROVER-IS-AUTHOR", "g-final")
}
