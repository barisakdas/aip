package e2e

// A pull request that changes the policy (G1 §5 step 9, scenario 50): it is judged by the trusted (base)
// policy, and its adapters must carry the digest of the policy file as it is in the head, the policy
// that is trusted after merge. The head bytes are only hashed, never parsed.

import (
	"strings"
	"testing"
)

// policyChange is a medium scenario whose pull request edits the policy file, approved for the high tier
// with a policy owner on the final gate. adapters, when set, gives the digest every adapter carries.
func policyChange(t *testing.T, edit func(r *Repo), adapters func(r *Repo) string) Verdict {
	t.Helper()
	r := scenario(t, "medium", agent)
	edit(r)
	if adapters != nil {
		d := adapters(r)
		for _, a := range adapterFiles {
			r.Head[a[1]] = adapterText(t, a[0], d)
		}
	}
	p := plan("high")
	p["g-final"] = []string{"approver-one", "approver-two"} // approver-one holds policy-owner
	r.ApprovePlan(p)
	return r.Check()
}

func wantOnly(t *testing.T, v Verdict, code string) {
	t.Helper()
	wantBlocked(t, v, code)
	if len(v.Res.Codes) != 1 {
		t.Fatalf("only %s should block: %v\n%s", code, v.Res.Codes, v.Out)
	}
}

func adpDetail(v Verdict) string {
	for _, f := range v.Res.Findings {
		if f.Code == "ADP-STALE" {
			return f.Detail
		}
	}
	return "<none>"
}

func TestPolicyChangeAdapters(t *testing.T) {
	tighten := func(r *Repo) { r.Head[policyRel] = r.Policy + "# tightened by the policy owner\n" }
	headDigest := func(r *Repo) string { return digest(r.Head[policyRel]) }
	baseDigest := func(r *Repo) string { return digest(r.Policy) }

	t.Run("policy-only-adapters-stale", func(t *testing.T) {
		v := policyChange(t, tighten, nil)
		wantOnly(t, v, "ADP-STALE")
		if adpDetail(v) != "head-policy" {
			t.Fatalf("detail: %q", adpDetail(v))
		}
		if !v.Res.Risk.PolicyChange || v.Res.Risk.Tier != "high" {
			t.Fatalf("a policy change must be high risk: %+v", v.Res.Risk)
		}
	})

	t.Run("policy-only-text-hint", func(t *testing.T) {
		r := scenario(t, "medium", agent)
		tighten(r)
		p := plan("high")
		p["g-final"] = []string{"approver-one", "approver-two"}
		r.ApprovePlan(p)
		code, out := r.CheckText()
		if code != 4 || !strings.Contains(out, "detail=head-policy\n") || !strings.Contains(out, "\nhint: this pull request changes the policy: set the aip-policy-digest line of every adapter") {
			t.Fatalf("%d\n%s", code, out)
		}
	})

	t.Run("policy-and-adapters-pass", func(t *testing.T) {
		wantPass(t, policyChange(t, tighten, headDigest))
	})

	t.Run("adapters-wrong-digest", func(t *testing.T) {
		v := policyChange(t, tighten, func(*Repo) string { return digest("some other policy") })
		wantOnly(t, v, "ADP-STALE")
	})

	t.Run("adapters-at-base-digest-in-policy-change", func(t *testing.T) {
		wantOnly(t, policyChange(t, tighten, baseDigest), "ADP-STALE")
	})

	t.Run("adapters-at-head-digest-without-policy-change", func(t *testing.T) {
		// The pull request does not touch the policy: the adapters must equal the trusted digest; a digest
		// of some unmerged policy is stale, without the head-policy detail.
		r := scenario(t, "medium", agent)
		for _, a := range adapterFiles {
			r.Head[a[1]] = adapterText(t, a[0], digest(r.Policy+"# a draft\n"))
		}
		r.ApprovePlan(plan("high")) // adapters are protected: high tier
		v := r.Check()
		wantBlocked(t, v, "ADP-STALE")
		if adpDetail(v) != "" {
			t.Fatalf("detail: %q", adpDetail(v))
		}
	})

	t.Run("policy-deleted", func(t *testing.T) {
		del := func(r *Repo) { delete(r.Head, policyRel) }
		// No head policy to match: the trusted digest applies.
		wantPass(t, policyChange(t, del, nil))
		wantOnly(t, policyChange(t, del, func(*Repo) string { return digest("") }), "ADP-STALE")
	})

	t.Run("no-in-repo-copy", func(t *testing.T) {
		// The trusted policy lives elsewhere (for example a parent repository) and the head has no file at
		// policyPath: the trusted digest applies.
		r := scenario(t, "medium", agent)
		delete(r.Base, policyRel)
		delete(r.Head, policyRel)
		r.ApprovePlan(plan("medium"))
		wantPass(t, r.Check())
	})

	t.Run("record-pins-the-judging-policy", func(t *testing.T) {
		// change.policy.sha256 names the policy that judges the pull request: the base policy. Pinning the
		// head policy is CHG-POLICY-STALE.
		v := policyChange(t, func(r *Repo) {
			tighten(r)
			r.Change["policy"].(map[string]any)["sha256"] = digest(r.Head[policyRel])
		}, headDigest)
		wantBlocked(t, v, "CHG-POLICY-STALE")
	})

	t.Run("head-policy-is-never-parsed", func(t *testing.T) {
		// A head policy that is not even a policy changes nothing but the digest the adapters must carry.
		garbage := func(r *Repo) { r.Head[policyRel] = "not: [a policy\n" }
		wantPass(t, policyChange(t, garbage, headDigest))
	})
}
