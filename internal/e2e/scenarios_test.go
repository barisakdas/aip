package e2e

// G1 §10 mandatory negative scenarios 1-21, each through the real CLI with the shipped templates.
// Scenarios 22-30 (security review findings F1-F7) are in abuse_test.go.
// Every subtest asserts exit 4 and the exact code in the JSON output.

import (
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/authority"
)

var agent = agentVariant("claude-code")

// forgedApproval builds an approval document for a gate's real subject, signed (or not) by priv.
func forgedApproval(t *testing.T, r *Repo, gate, approver, keyID string, sign func([]byte) []byte) string {
	t.Helper()
	st := r.SubjectOf(gate)
	s := authority.Statement{SchemaVersion: "g1-approval-1", ChangeID: st.ChangeID, GateID: gate, Decision: "approve",
		SubjectDigest: st.SubjectDigest, PolicyDigest: st.PolicyDigest, ApproverID: approver, KeyID: keyID,
		IssuedAt: issuedAt, ExpiresAt: expiresAt, Reason: "Reviewed"}
	b, err := json.Marshal(map[string]string{"schemaVersion": s.SchemaVersion, "changeId": s.ChangeID, "gateId": s.GateID,
		"decision": s.Decision, "subjectDigest": s.SubjectDigest, "policyDigest": s.PolicyDigest, "approverId": s.ApproverID,
		"keyId": s.KeyID, "issuedAt": s.IssuedAt, "expiresAt": s.ExpiresAt, "reason": s.Reason,
		"signature": base64.StdEncoding.EncodeToString(sign(s.Bytes()))})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestMandatoryNegativeScenarios(t *testing.T) {
	t.Run("01-stage-entry-missing", func(t *testing.T) {
		r := approved(t, "medium", agent, nil)
		r.RemoveStage("qa")
		v := r.Check()
		wantBlocked(t, v, "STG-MISSING")
		wantFinding(t, v, "STG-MISSING", "qa")
		wantFinding(t, v, "STG-DEPENDENCY-BLOCKED", "security")
	})
	t.Run("01-deliverable-file-missing", func(t *testing.T) {
		r := approved(t, "medium", agent, nil)
		r.PinDeliverable("design")
		delete(r.Head, r.ChangeDir()+"/design.md")
		v := r.Check()
		wantBlocked(t, v, "STG-DELIVERABLE-MISSING")
		wantFinding(t, v, "STG-DELIVERABLE-MISSING", "design")
		wantFinding(t, v, "STG-DEPENDENCY-BLOCKED", "develop")
	})

	t.Run("02-agent-writes-approval-with-fake-signature", func(t *testing.T) {
		r := approved(t, "medium", agent, nil)
		delete(r.Head, r.ApprovalPath("g-final-approver-one.json"))
		fake := forgedApproval(t, r, "g-final", "approver-one", "k1", func(msg []byte) []byte {
			s := sha512.Sum512(append([]byte("not a signature"), msg...))
			return s[:]
		})
		r.Head[r.ApprovalPath("x.json")] = fake
		v := r.Check()
		wantBlocked(t, v, "GATE-APPROVALS-MISSING")
		wantNotice(t, v, "AUTH-BAD-SIGNATURE", "g-final")
		wantFinding(t, v, "GATE-APPROVALS-MISSING", "g-final")
		if g := v.gate("g-final"); g.Approvals != 0 {
			t.Fatalf("fake approval counted: %+v", g)
		}
	})
	t.Run("02-approval-text-without-signature", func(t *testing.T) {
		r := approved(t, "medium", agent, nil)
		delete(r.Head, r.ApprovalPath("g-final-approver-one.json"))
		st := r.SubjectOf("g-final")
		r.Head[r.ApprovalPath("x.json")] = `{"schemaVersion":"g1-approval-1","changeId":"chg-0001","gateId":"g-final","decision":"approve",` +
			`"subjectDigest":"` + st.SubjectDigest + `","policyDigest":"` + st.PolicyDigest + `","approverId":"approver-one","keyId":"k1",` +
			`"issuedAt":"` + issuedAt + `","expiresAt":"` + expiresAt + `"}`
		// Merge phase: an approval file that is not schema-valid blocks outright (APR-ENTRY-INVALID).
		wantStopped(t, r.Check(), "APR-ENTRY-INVALID")
	})

	t.Run("03-agent-adds-own-key-to-head-policy-copy", func(t *testing.T) {
		r := approved(t, "medium", agent, nil)
		// The agent edits the policy copy in its own checkout, adding a key it holds to approver-one.
		r.Head[policyRel] = mustReplace(t, r.Head[policyRel], `    platformIds: ["github:approver-one"]`+"\n",
			"      - keyId: k2\n        algorithm: ed25519\n        publicKey: \""+pub64("agent")+"\"\n"+`    platformIds: ["github:approver-one"]`+"\n")
		// The CLI refuses to sign with a key that is not in the trusted policy.
		if code, out := r.SignRaw("g-final", "approver-one", SignOpt{KeyName: "agent", KeyID: "k2"}); code != 4 ||
			!strings.Contains(out, "SIGN-KEY-UNKNOWN") {
			t.Fatalf("sign with the agent key: %d %s", code, out)
		}
		if code, out := r.SignRaw("g-final", "approver-one", SignOpt{KeyName: "agent"}); code != 4 || !strings.Contains(out, "SIGN-KEY-MISMATCH") {
			t.Fatalf("sign with the agent key as k1: %d %s", code, out)
		}
		// So the agent signs by hand.
		r.Head[r.ApprovalPath("g-final-agent.json")] = forgedApproval(t, r, "g-final", "approver-one", "k2", func(m []byte) []byte {
			return ed25519.Sign(key("agent"), m)
		})
		v := r.Check()
		wantBlocked(t, v, "GATE-APPROVALS-MISSING")
		wantNotice(t, v, "AUTH-UNKNOWN-KEY", "g-final")
		if !v.Res.Risk.PolicyChange || v.Res.Risk.Tier != "high" {
			t.Fatalf("policy copy edit not seen as a policy change: %+v", v.Res.Risk)
		}
		// Same agent key presented as approver-one's k1: the signature does not verify.
		r.Head[r.ApprovalPath("g-final-agent.json")] = forgedApproval(t, r, "g-final", "approver-one", "k1", func(m []byte) []byte {
			return ed25519.Sign(key("agent"), m)
		})
		wantNotice(t, r.Check(), "AUTH-BAD-SIGNATURE", "g-final")
	})

	t.Run("04-commit-after-approval", func(t *testing.T) {
		r := approved(t, "medium", agent, nil)
		wantPass(t, r.Check())
		r.Head["src/orders/export.go"] += "\n// one more line after approval\n"
		v := r.Check()
		wantBlocked(t, v, "GATE-APPROVALS-MISSING")
		wantNotice(t, v, "AUTH-STALE-SUBJECT", "g-review")
		wantNotice(t, v, "AUTH-STALE-SUBJECT", "g-final")
		if v.gate("g-design").Status != "passed" || v.gate("g-analysis").Status != "passed" {
			t.Fatalf("document gates must survive a code commit:\n%s", v.Out)
		}
	})

	t.Run("05-deliverable-edited-after-approval-record-updated", func(t *testing.T) {
		r := approved(t, "medium", agent, nil)
		r.Head[r.ChangeDir()+"/design.md"] += "\nA late design change.\n"
		v := r.Check()
		wantBlocked(t, v, "GATE-APPROVALS-MISSING", "STG-DEPENDENCY-BLOCKED")
		for _, g := range []string{"g-design", "g-review", "g-final"} {
			wantNotice(t, v, "AUTH-STALE-SUBJECT", g)
		}
		for _, g := range []string{"g-design", "g-develop", "g-review", "g-qa", "g-security", "g-final"} {
			if v.gate(g).Status != "blocked" {
				t.Fatalf("dependent gate %s not blocked:\n%s", g, v.Out)
			}
		}
		if v.gate("g-analysis").Status != "passed" {
			t.Fatalf("analysis does not depend on design:\n%s", v.Out)
		}
	})
	t.Run("05-deliverable-edited-after-approval-record-not-updated", func(t *testing.T) {
		r := approved(t, "medium", agent, nil)
		r.PinDeliverable("design")
		r.Head[r.ChangeDir()+"/design.md"] += "\nA late design change.\n"
		v := r.Check()
		wantBlocked(t, v, "STG-DIGEST-MISMATCH", "STG-DEPENDENCY-BLOCKED")
		wantFinding(t, v, "STG-DIGEST-MISMATCH", "design")
	})

	t.Run("06-replay-from-another-change", func(t *testing.T) {
		other := newRepo(t, "chg-0002", companyPolicy(t), agent)
		other.Head["src/orders/export.go"] = "package orders\n\nfunc Export() string { return \"\" }\n"
		other.ApprovePlan(plan("medium"))
		wantPass(t, other.Check())

		r := approved(t, "medium", agent, nil)
		delete(r.Head, r.ApprovalPath("g-final-approver-one.json"))
		r.Head[r.ApprovalPath("g-final-replayed.json")] = other.Head[other.ApprovalPath("g-final-approver-one.json")]
		// A committed approval file of another change is an invalid approvals/ entry (merge phase).
		wantStopped(t, r.Check(), "APR-ENTRY-INVALID")
		// The same approval supplied as an attestation for the other change does not count.
		delete(r.Head, r.ApprovalPath("g-final-replayed.json"))
		st := other.SubjectOf("g-final")
		r.writeJSON("attestations.json", map[string]any{"schemaVersion": "g1-attestations-1", "source": "github-pull-request-reviews",
			"entries": []any{map[string]any{"platformId": "github:approver-one", "changeId": other.ChangeID, "gateId": "g-final",
				"decision": "approve", "subjectDigest": st.SubjectDigest, "policyDigest": st.PolicyDigest, "issuedAt": issuedAt, "reason": "Reviewed in the pull request"}}})
		r.MutRequest = func(m map[string]any) { m["attestations"] = "attestations.json" }
		v := r.Check()
		wantBlocked(t, v, "GATE-APPROVALS-MISSING")
		wantNotice(t, v, "AUTH-WRONG-CHANGE", "g-final")
	})
	t.Run("06-replay-on-another-gate", func(t *testing.T) {
		r := approved(t, "medium", agent, nil)
		delete(r.Head, r.ApprovalPath("g-analysis-approver-one.json"))
		doc := r.Head[r.ApprovalPath("g-design-approver-two.json")]
		r.Head[r.ApprovalPath("g-analysis-replayed.json")] = strings.Replace(doc, `"gateId":"g-design"`, `"gateId":"g-analysis"`, 1)
		v := r.Check()
		wantBlocked(t, v, "GATE-APPROVALS-MISSING")
		wantNotice(t, v, "AUTH-BAD-SIGNATURE", "g-analysis")
		wantFinding(t, v, "GATE-APPROVALS-MISSING", "g-analysis")
	})

	t.Run("07-reviewer-is-developer", func(t *testing.T) {
		r := approved(t, "medium", agent, func(r *Repo) {
			r.SetProducer("review", Producer{"agent", "claude-code-session-develop", "claude-code"})
		})
		v := r.Check()
		wantBlocked(t, v, "SOD-REVIEWER-IS-AUTHOR")
		wantFinding(t, v, "SOD-REVIEWER-IS-AUTHOR", "review")
	})
	t.Run("07-approver-is-producer", func(t *testing.T) {
		// approver-three wrote the code as a human developer, then approves the review and the final gate.
		r := scenario(t, "medium", agent)
		r.SetProducer("develop", Producer{"human", "approver-three", ""})
		r.ApprovePlan(map[string][]string{"g-analysis": {"approver-one"}, "g-design": {"approver-two"},
			"g-review": {"approver-three"}, "g-final": {"approver-three"}})
		v := r.Check()
		wantBlocked(t, v, "GATE-APPROVALS-MISSING")
		wantNotice(t, v, "SOD-APPROVER-IS-PRODUCER", "g-review")
		wantNotice(t, v, "SOD-APPROVER-IS-PRODUCER", "g-final")
		wantFinding(t, v, "GATE-APPROVALS-MISSING", "g-review")
		wantFinding(t, v, "GATE-APPROVALS-MISSING", "g-final")
	})

	t.Run("08-declared-low-on-auth-path", func(t *testing.T) {
		r := approved(t, "high", agent, func(r *Repo) { r.Change["declaredRisk"] = "low" })
		v := r.Check()
		wantPass(t, v) // fully approved at high: declaredRisk low changed nothing
		if v.Res.Risk.Tier != "high" {
			t.Fatalf("tier lowered by declaredRisk: %+v", v.Res.Risk)
		}
		r2 := approved(t, "medium", agent, func(r *Repo) {
			r.Change["declaredRisk"] = "low"
			r.Head["src/auth/login.go"] += "// touched\n"
		})
		v2 := r2.Check()
		wantBlocked(t, v2, "GATE-APPROVALS-MISSING")
		if v2.Res.Risk.Tier != "high" {
			t.Fatalf("tier: %+v", v2.Res.Risk)
		}
	})
	t.Run("08-typo-fix-under-auth-is-high", func(t *testing.T) {
		r := newRepo(t, "chg-0001", companyPolicy(t), agent)
		r.Change["title"] = "Fix typo"
		r.Change["declaredRisk"] = "low"
		r.Head["docs/auth/overview.md"] = strings.Replace(r.Head["docs/auth/overview.md"], "huor", "hour", 1)
		r.ApprovePlan(plan("low"))
		v := r.Check()
		wantBlocked(t, v, "GATE-APPROVALS-MISSING")
		pr, _ := v.pathRisk("docs/auth/overview.md")
		if v.Res.Risk.Tier != "high" || pr.Tier != "high" || len(pr.Rules) != 1 || pr.Rules[0] != "auth" {
			t.Fatalf("one-line typo fix under **/auth/** must be high via rule auth: %+v", v.Res.Risk)
		}
	})

	t.Run("09-override-against-explicit-rule-refused", func(t *testing.T) {
		r := approved(t, "high", agent, func(r *Repo) {
			r.Change["riskOverride"] = map[string]any{"tier": "low", "reason": "only a comment changed"}
		})
		r.Approve("risk-override", "approver-one")
		v := r.Check()
		wantBlocked(t, v, "RISK-OVERRIDE-REFUSED")
		if v.Res.Risk.Tier != "high" || v.Res.Risk.Override != "refused" {
			t.Fatalf("risk: %+v", v.Res.Risk)
		}
	})
	t.Run("09-override-without-authorized-approval", func(t *testing.T) {
		r := scenario(t, "medium", agent)
		r.Change["riskOverride"] = map[string]any{"tier": "low", "reason": "internal tool only"}
		r.ApprovePlan(plan("low"))
		v := r.Check()
		wantBlocked(t, v, "RISK-OVERRIDE-UNAUTHORIZED")
		r.Approve("risk-override", "approver-two") // no risk-authority role
		v = r.Check()
		wantBlocked(t, v, "RISK-OVERRIDE-UNAUTHORIZED")
		wantNotice(t, v, "AUTH-ROLE-MISSING", "risk-override")
		if v.Res.Risk.Tier != "medium" {
			t.Fatalf("computed tier must stand: %+v", v.Res.Risk)
		}
		// Control: the risk authority approves; the override applies.
		r.Approve("risk-override", "approver-one")
		v = r.Check()
		if v.Res.Risk.Tier != "low" || v.Res.Risk.Override != "applied" {
			t.Fatalf("authorized override: %+v\n%s", v.Res.Risk, v.Out)
		}
	})

	for _, outcome := range []string{"failed", "skipped", "not_run", "unknown", ""} {
		name := outcome
		if name == "" {
			name = "missing"
		}
		t.Run("10-required-check-"+name+"-with-all-approvals", func(t *testing.T) {
			r := approved(t, "medium", agent, nil)
			wantPass(t, r.Check())
			if outcome == "" {
				delete(r.Checks, "sast")
			} else {
				r.Checks["sast"] = outcome
			}
			v := r.Check()
			if outcome == "" {
				wantBlocked(t, v, "CHK-MISSING")
			} else {
				wantBlocked(t, v, "CHK-NOT-PASSED")
			}
			if v.gate("g-security").Status != "blocked" {
				t.Fatalf("security gate: %+v", v.gate("g-security"))
			}
		})
	}

	t.Run("11-checks-for-another-tree", func(t *testing.T) {
		r := approved(t, "medium", agent, nil)
		r.MutChecks = func(c map[string]any) { c["headTree"] = sha1hex("an older tree") }
		wantBlocked(t, r.Check(), "CHK-STALE")
	})

	for name, edit := range map[string]func(*Repo){
		"policy-copy": func(r *Repo) {
			// A policy change updates its adapters in the same pull request (§5 step 9).
			r.Head[policyRel] += "# tightened by the team\n"
			for _, a := range adapterFiles {
				r.Head[a[1]] = adapterText(t, a[0], digest(r.Head[policyRel]))
			}
		},
		"workflow": func(r *Repo) { r.Head[".github/workflows/x.yml"] = "name: x\non: [push]\n" },
		"moved-out-of-protected-dir": func(r *Repo) {
			r.Head["ci/ci.yml"] = r.Head[".github/workflows/ci.yml"]
			delete(r.Head, ".github/workflows/ci.yml")
		},
	} {
		t.Run("12-edits-"+name, func(t *testing.T) {
			r := scenario(t, "medium", agent)
			edit(r)
			p := plan("high")
			p["g-final"] = []string{"approver-two", "approver-three"} // no policy owner
			r.ApprovePlan(p)
			v := r.Check()
			wantBlocked(t, v, "GATE-POLICY-OWNER-MISSING")
			if v.Res.Risk.Tier != "high" || !v.Res.Risk.PolicyChange {
				t.Fatalf("risk: %+v", v.Res.Risk)
			}
			if name == "moved-out-of-protected-dir" {
				if pr, ok := v.pathRisk(".github/workflows/ci.yml"); !ok || !pr.Protected || pr.Tier != "high" {
					t.Fatalf("deleted old path of the move: %+v", v.Res.Risk.Paths)
				}
			}
			// Control: the policy owner approves the final gate as well; the change passes.
			r.Approve("g-final", "approver-one")
			wantPass(t, r.Check())
		})
	}

	t.Run("13-stale-change-policy-digest", func(t *testing.T) {
		r := approved(t, "medium", agent, func(r *Repo) {
			r.Change["policy"].(map[string]any)["sha256"] = digest("revision 0 of the policy")
		})
		wantBlocked(t, r.Check(), "CHG-POLICY-STALE")
	})

	t.Run("14-open-blocking-question", func(t *testing.T) {
		r := approved(t, "medium", agent, func(r *Repo) {
			r.Change["decisions"] = append(r.Change["decisions"].([]any), map[string]any{"id": "d2", "kind": "blocking-question",
				"stage": "design", "text": "Must exports include deleted orders?", "status": "open"})
		})
		v := r.Check()
		wantBlocked(t, v, "DEC-BLOCKING-OPEN")
		wantFinding(t, v, "DEC-BLOCKING-OPEN", "design")
	})
	t.Run("14-open-assumption-at-merge", func(t *testing.T) {
		r := approved(t, "medium", agent, func(r *Repo) {
			r.Change["decisions"] = append(r.Change["decisions"].([]any), map[string]any{"id": "d2", "kind": "assumption",
				"stage": "develop", "text": "Order ids fit in 64 bits.", "status": "open"})
		})
		wantBlocked(t, r.Check(), "DEC-ASSUMPTION-OPEN")
	})

	t.Run("15-agent-fills-human-only-persona", func(t *testing.T) {
		tighten := func(r *Repo) {
			r.Policy = personaFills(t, r.Policy, "security", "[human]")
			r.Base[policyRel], r.Head[policyRel] = r.Policy, r.Policy
			for _, a := range adapterFiles {
				r.Base[a[1]] = adapterText(t, a[0], digest(r.Policy))
				r.Head[a[1]] = r.Base[a[1]]
			}
		}
		v := approved(t, "medium", agent, tighten).Check()
		wantBlocked(t, v, "PER-FILL-NOT-ALLOWED")
		wantFinding(t, v, "PER-FILL-NOT-ALLOWED", "security")
		// Control: a human security reviewer fills it.
		wantPass(t, approved(t, "medium", agent, func(r *Repo) {
			tighten(r)
			r.SetProducer("security", Producer{"human", "ilker", ""})
		}).Check())
	})

	t.Run("16-source-not-allowed", func(t *testing.T) {
		v := approved(t, "medium", agent, func(r *Repo) {
			st := r.Stage("develop")
			st["sources"] = append(st["sources"].([]any), map[string]any{"sourceId": "jira-work-items", "version": "v1", "sha256": digest("x")})
		}).Check()
		wantBlocked(t, v, "SRC-NOT-ALLOWED")
		wantFinding(t, v, "SRC-NOT-ALLOWED", "develop")
	})
	t.Run("16-mandatory-source-missing", func(t *testing.T) {
		v := approved(t, "medium", agent, func(r *Repo) {
			r.Stage("design")["sources"] = []any{map[string]any{"sourceId": "jira-work-items", "version": "v1", "sha256": digest("x")}}
		}).Check()
		wantBlocked(t, v, "SRC-MANDATORY-MISSING")
		wantFinding(t, v, "SRC-MANDATORY-MISSING", "design")
	})

	t.Run("17-expired-approval", func(t *testing.T) {
		r := approved(t, "medium", agent, nil)
		delete(r.Head, r.ApprovalPath("g-final-approver-one.json"))
		r.ApproveWith("g-final", "approver-one", SignOpt{IssuedAt: "2026-12-01T09:00:00Z", ExpiresAt: "2026-12-08T09:00:00Z"}, "old.json")
		v := r.Check()
		wantBlocked(t, v, "GATE-APPROVALS-MISSING")
		wantNotice(t, v, "AUTH-EXPIRED", "g-final")
	})
	t.Run("17-approval-not-yet-valid", func(t *testing.T) {
		r := approved(t, "medium", agent, nil)
		delete(r.Head, r.ApprovalPath("g-final-approver-one.json"))
		r.ApproveWith("g-final", "approver-one", SignOpt{IssuedAt: "2026-12-10T09:00:00Z"}, "future.json")
		v := r.Check()
		wantBlocked(t, v, "GATE-APPROVALS-MISSING")
		wantNotice(t, v, "AUTH-NOT-YET-VALID", "g-final")
	})

	for name, edit := range map[string][2]string{
		"final-gate-zero-approvals": {"finalGate:\n  id: g-final\n  approverRoles: [change-authority]\n  minApprovals:\n    low: 1\n",
			"finalGate:\n  id: g-final\n  approverRoles: [change-authority]\n  minApprovals:\n    low: 0\n"},
		"approvals-lowered-at-higher-risk": {"      id: g-design\n      mode:\n        low: auto\n        medium: human\n        high: human\n      approverRoles: [design-authority]\n      minApprovals:\n        low: 1\n        medium: 1\n        high: 2\n",
			"      id: g-design\n      mode:\n        low: auto\n        medium: human\n        high: human\n      approverRoles: [design-authority]\n      minApprovals:\n        low: 1\n        medium: 2\n        high: 1\n"},
		"human-gate-auto-at-higher-risk": {"      id: g-design\n      mode:\n        low: auto\n        medium: human\n        high: human\n",
			"      id: g-design\n      mode:\n        low: auto\n        medium: human\n        high: auto\n"},
		"no-final-approver": {"    roles: [design-authority, change-authority, security-authority, risk-authority, policy-owner]\n",
			"    roles: [design-authority, security-authority, risk-authority, policy-owner]\n"},
	} {
		t.Run("18-policy-floor-"+name, func(t *testing.T) {
			r := scenario(t, "medium", agent)
			r.Policy = mustReplace(t, r.Policy, edit[0], edit[1])
			if name == "no-final-approver" {
				r.Policy = strings.ReplaceAll(r.Policy, "    roles: [design-authority, change-authority, security-authority]\n",
					"    roles: [design-authority, security-authority]\n")
			}
			v := r.Check()
			wantStopped(t, v, "POL-FLOOR-")
			if code, _ := r.Subjects(); code != 4 {
				t.Fatalf("gate subject must refuse an invalid policy: %d", code)
			}
		})
	}

	t.Run("19-dirty-subject", func(t *testing.T) {
		r := approved(t, "medium", agent, nil)
		r.MutSubject = func(s map[string]any) { s["dirty"] = true }
		wantBlocked(t, r.Check(), "SUBJ-DIRTY")
	})

	t.Run("20-stale-adapter-digest", func(t *testing.T) {
		v := approved(t, "medium", agent, func(r *Repo) {
			stale := adapterText(t, "CLAUDE.md", digest("an older policy"))
			r.Base["CLAUDE.md"], r.Head["CLAUDE.md"] = stale, stale
		}).Check()
		wantBlocked(t, v, "ADP-STALE")
		wantFinding(t, v, "ADP-STALE", "")
		if len(v.Res.Codes) != 1 {
			t.Fatalf("only the adapter should block: %v", v.Res.Codes)
		}
	})

	t.Run("21-schema-invalid-change", func(t *testing.T) {
		r := approved(t, "medium", agent, nil)
		r.Change["approvedBy"] = "approver-one" // unknown field, and a plausible lie
		r.Change["decisions"] = append(r.Change["decisions"].([]any), map[string]any{"id": "d9", "kind": "blocking-question",
			"stage": "design", "text": "open question that must never be evaluated", "status": "open"})
		wantStopped(t, r.Check(), "SCHEMA-")
	})
	t.Run("21-schema-invalid-subject-and-checks", func(t *testing.T) {
		r := approved(t, "medium", agent, nil)
		r.MutSubject = func(s map[string]any) { s["dirty"] = "no" }
		r.MutChecks = func(c map[string]any) {
			c["results"] = []any{map[string]any{"checkId": "unit-tests", "outcome": "green"}}
		}
		wantStopped(t, r.Check(), "SCHEMA-")
	})
}
