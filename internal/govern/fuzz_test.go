package govern

import (
	"encoding/json"
	"testing"
)

// FuzzEvaluate mutates a valid input with fuzzer-chosen operations and asserts that Evaluate never panics
// (no IN-INTERNAL-ERROR), stays deterministic and blocks whenever it reports a code.
func FuzzEvaluate(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3}, "x")
	f.Add([]byte{5, 9, 13, 200, 7}, "")
	f.Add([]byte{255, 128, 64, 32, 16, 8}, "../a")
	f.Fuzz(func(t *testing.T, ops []byte, s string) {
		if len(ops) > 64 {
			ops = ops[:64]
		}
		in := refInput(TierMedium, "fuzz")
		approve(t, &in, approvalPlan[TierMedium])
		for i, op := range ops {
			mutate(&in, op, i, s)
		}
		r := Evaluate(in)
		if hasCode(r, CodeInInternal) {
			t.Fatalf("internal error for ops %v %q", ops, s)
		}
		if (r.Result == ResultPass) != (len(r.Codes) == 0) {
			t.Fatalf("result %s with codes %v", r.Result, r.Codes)
		}
		a, _ := json.Marshal(r)
		b, _ := json.Marshal(Evaluate(in))
		if string(a) != string(b) {
			t.Fatal("not deterministic")
		}
		SubjectDigests(in)
	})
}

func mutate(in *Input, op byte, i int, s string) {
	p, c := in.Policy, in.Change
	if p == nil {
		p = &Policy{} // policy already removed: later policy mutations hit a scratch value
	}
	pick := func(n int) int {
		if n == 0 {
			return 0
		}
		return (int(op) + i) % n
	}
	switch op % 32 {
	case 0:
		in.Policy = nil
	case 1:
		in.Change = nil
	case 2:
		in.Subject = nil
	case 3:
		in.Checks = nil
	case 4:
		in.Phase = Phase(s)
	case 5:
		if len(p.Stages) > 0 {
			p.Stages = p.Stages[:pick(len(p.Stages))]
		}
	case 6:
		if len(p.Stages) > 0 {
			st := &p.Stages[pick(len(p.Stages))]
			st.DependsOn = append(st.DependsOn, s)
		}
	case 7:
		if len(p.Stages) > 0 {
			p.Stages[pick(len(p.Stages))].Subject = s
		}
	case 8:
		p.FinalGate = nil
	case 9:
		if c != nil && len(c.Stages) > 0 {
			k := pick(len(c.Stages))
			c.Stages = append(c.Stages[:k], c.Stages[k+1:]...)
		}
	case 10:
		if c != nil && len(c.Stages) > 0 {
			c.Stages[pick(len(c.Stages))].Producer.ID = s
		}
	case 11:
		if c != nil {
			c.Decisions = append(c.Decisions, Decision{ID: "z" + string(rune('a'+i%26)), Kind: "blocking-question", Stage: s, Status: "open"})
		}
	case 12:
		in.Deliverables = nil
	case 13:
		in.Adapters = nil
	case 14:
		in.Approvals = append(in.Approvals, Approval{ApproverID: s, GateID: s, Decision: s})
	case 15:
		if len(in.Approvals) > 0 {
			in.Approvals[pick(len(in.Approvals))].SubjectDigest = s
		}
	case 16:
		if in.Subject != nil {
			in.Subject.ChangedPaths = append(in.Subject.ChangedPaths, ChangedPath{Status: "M", Path: s})
		}
	case 17:
		if c != nil {
			c.RiskOverride = &RiskOverride{Tier: tiers[pick(3)], Reason: s}
		}
	case 18:
		if c != nil {
			c.DeclaredRisk = Tier(s)
		}
	case 19:
		p.Risk.Rules = append(p.Risk.Rules, RiskRule{ID: "r" + string(rune('a'+i%26)), Tier: TierHigh, Paths: []string{s}})
	case 20:
		p.ProtectedPaths = append(p.ProtectedPaths, s)
	case 21:
		if len(p.Personas) > 0 {
			p.Personas[pick(len(p.Personas))].Fills = []string{s}
		}
	case 22:
		if in.Checks != nil && len(in.Checks.Results) > 0 {
			in.Checks.Results[pick(len(in.Checks.Results))].Outcome = s
		}
	case 23:
		in.PolicyPath = s
	case 24:
		if len(p.Stages) > 0 {
			st := &p.Stages[pick(len(p.Stages))]
			st.Reviews = append(st.Reviews, s)
		}
	case 25:
		if len(p.Stages) > 0 {
			p.Stages[pick(len(p.Stages))].Gate.Mode.Medium = ModeHuman
		}
	case 26:
		if c != nil && len(c.Stages) > 0 {
			c.Stages[pick(len(c.Stages))].Escalate = true
		}
	case 27:
		if c != nil && len(c.Stages) > 0 {
			c.Stages[pick(len(c.Stages))].Sources = append(c.Stages[0].Sources, SourceCitation{SourceID: s})
		}
	case 28:
		p.Approvers = p.Approvers[:pick(len(p.Approvers)+1)]
	case 29:
		in.Rejected = append(in.Rejected, Finding{Code: s})
	case 30:
		if in.Subject != nil {
			in.Subject.Dirty = !in.Subject.Dirty
		}
	case 31:
		if len(p.Stages) > 1 {
			p.Stages[0], p.Stages[len(p.Stages)-1] = p.Stages[len(p.Stages)-1], p.Stages[0]
		}
	}
}
