//go:build !aip_verifier_only

package e2e

// An open pull request after a policy pull request merged into the target branch (G1 §2.3: an approval
// binds the policy digest). Before the rebase the open pull request is blocked; the repair is: rebase
// (here: the base and the checkout take the new policy and adapters), `aip change repin`, sign every
// approval again. Then the change reaches pass.

import (
	"strings"
	"testing"
)

func TestAuthoringRepinAfterPolicyMerge(t *testing.T) {
	a := newAuthoring(t, "medium")
	a.start()
	a.work("analysis")
	a.work("design")
	p := plan("medium")
	a.approve("g-analysis", p["g-analysis"][0])
	a.approve("g-design", p["g-design"][0])

	// A policy pull request merges: revision 2, and its adapters carry the new digest.
	newPolicy := mustReplace(t, a.r.Policy, "\nrevision: 1\n", "\nrevision: 2\n") + "# revision 2: tightened by the policy owner\n"
	a.r.Policy = newPolicy
	a.r.writeFile("trusted/"+policyRel, []byte(newPolicy))

	// Before the rebase: the open pull request still carries the old policy and adapters, and its record
	// pins the old policy. The merge check is blocked.
	for _, s := range []string{"develop", "review", "qa", "security"} {
		a.work(s)
	}
	v := a.gateCheck()
	wantBlocked(t, v, "CHG-POLICY-STALE", "ADP-STALE")
	wantNotice(t, v, "AUTH-STALE-POLICY", "g-analysis")
	// change status prints the same hint as change check.
	code, out := a.change([]string{"status"}, "--policy", a.r.path("trusted/"+policyRel))
	if code != 0 || !strings.Contains(out, "\nhint: the record pins another policy than the policy file read") || !strings.Contains(out, "run aip change repin") {
		t.Fatalf("status before repin: %d\n%s", code, out)
	}

	// The rebase: the target branch's policy and adapters arrive in the base and in the checkout.
	d := digest(newPolicy)
	a.r.Base[policyRel] = newPolicy
	a.r.writeFile("head/"+policyRel, []byte(newPolicy))
	for _, ad := range adapterFiles {
		text := adapterText(t, ad[0], d)
		a.r.Base[ad[1]] = text
		a.r.writeFile("head/"+ad[1], []byte(text))
	}
	v = a.gateCheck()
	wantBlocked(t, v, "CHG-POLICY-STALE")
	if v.hasCode("ADP-STALE") {
		t.Fatalf("the rebase should clear ADP-STALE:\n%s", v.Out)
	}

	// repin: dry-run shows the write and the approvals that must be signed again; then it writes.
	code, out = a.change([]string{"repin"}, "--dry-run")
	if code != 0 || !strings.Contains(out, "would write .ai/changes/chg-0001/change.yaml (policy acme-governance revision 2 sha256 "+d+", was acme-governance revision 1 sha256 ") {
		t.Fatalf("repin dry-run: %d\n%s", code, out)
	}
	out = a.must([]string{"repin"})
	for _, g := range []string{"g-analysis", "g-design"} {
		if !strings.Contains(out, "\nwarning: approval approvals/"+g+"-"+p[g][0]+".json (gate "+g+", approver "+p[g][0]+") binds the previous policy and no longer counts: sign it again\n") {
			t.Fatalf("repin does not name the stale approval of %s:\n%s", g, out)
		}
	}
	if code, out := a.change([]string{"repin"}); code != 4 || !strings.Contains(out, "finding CHG-POLICY-CURRENT ref=change\nhint: the record already pins") {
		t.Fatalf("second repin: %d\n%s", code, out)
	}
	// Repinned, not yet re-signed: the approvals are stale (by design), nothing else blocks on the policy.
	v = a.gateCheck()
	if v.hasCode("CHG-POLICY-STALE") || v.hasCode("ADP-STALE") {
		t.Fatalf("repin left a policy finding:\n%s", v.Out)
	}
	wantNotice(t, v, "AUTH-STALE-POLICY", "g-analysis")
	wantNotice(t, v, "AUTH-STALE-POLICY", "g-design")

	// Sign again, then the tree-bound gates; pass.
	a.approve("g-analysis", p["g-analysis"][0])
	a.approve("g-design", p["g-design"][0])
	a.approveTree("g-review", p["g-review"][0])
	a.approveTree("g-final", p["g-final"][0])
	wantPass(t, a.gateCheck())
}
