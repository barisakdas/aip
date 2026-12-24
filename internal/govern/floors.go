package govern

import (
	"regexp"
	"sort"

	"github.com/barisakdas/aip/internal/authority"
)

var (
	idPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	hex64      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hex40      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	gateModes  = map[string]bool{ModeAuto: true, ModeHuman: true}
	actorKinds = map[string]bool{KindHuman: true, KindAgent: true}
)

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func anyHeld(approvers []Approver, roles []string) bool {
	for _, a := range approvers {
		for _, r := range a.Roles {
			if contains(roles, r) {
				return true
			}
		}
	}
	return false
}

// topoOrder returns the stage ids in a stable topological order (ready stages are taken in declaration
// order) and the ids left in or behind a cycle. Unresolved dependencies are ignored here.
func topoOrder(stages []Stage) (order, cyclic []string) {
	index := map[string]int{}
	for i, s := range stages {
		if _, dup := index[s.ID]; !dup {
			index[s.ID] = i
		}
	}
	indegree := make([]int, len(stages))
	children := make([][]int, len(stages))
	for i, s := range stages {
		if index[s.ID] != i {
			continue
		}
		seen := map[string]bool{}
		for _, d := range s.DependsOn {
			j, ok := index[d]
			if !ok || seen[d] {
				continue
			}
			seen[d] = true
			indegree[i]++
			children[j] = append(children[j], i)
		}
	}
	done := make([]bool, len(stages))
	for {
		next := -1
		for i, s := range stages {
			if !done[i] && index[s.ID] == i && indegree[i] == 0 {
				next = i
				break
			}
		}
		if next < 0 {
			break
		}
		done[next] = true
		order = append(order, stages[next].ID)
		for _, c := range children[next] {
			indegree[c]--
		}
	}
	for i, s := range stages {
		if !done[i] && index[s.ID] == i {
			cyclic = append(cyclic, s.ID)
		}
	}
	return order, cyclic
}

type findingSet struct{ list []Finding }

func (f *findingSet) add(x Finding) { f.list = append(f.list, x) }

// ValidatePolicy checks the protocol floors of §2.1 and the value domains the floors rely on. policyPath is
// the repository-relative path of the policy file. It returns sorted unique POL-FLOOR-* findings, or
// IN-POLICY-MISSING for a nil policy; an empty result means the policy is usable.
func ValidatePolicy(p *Policy, policyPath string) []Finding {
	if p == nil {
		return []Finding{{Code: CodeInPolicyMissing}}
	}
	var f findingSet
	ids := func(kind string, list []string) map[string]bool {
		set := map[string]bool{}
		for _, id := range list {
			if !idPattern.MatchString(id) {
				f.add(Finding{Code: CodeFloorID, Ref: kind + ":" + id})
			}
			if set[id] {
				f.add(Finding{Code: CodeFloorDuplicate, Ref: kind + ":" + id})
			}
			set[id] = true
		}
		return set
	}
	var personaIDs, sourceIDs, checkIDs, stageIDs, ruleIDs, approverIDs, gateIDs, platformIDs []string
	for _, x := range p.Personas {
		personaIDs = append(personaIDs, x.ID)
	}
	for _, x := range p.Sources {
		sourceIDs = append(sourceIDs, x.ID)
	}
	for _, x := range p.Checks {
		checkIDs = append(checkIDs, x.ID)
	}
	for _, x := range p.Stages {
		stageIDs = append(stageIDs, x.ID)
		gateIDs = append(gateIDs, x.Gate.ID)
	}
	if p.FinalGate != nil {
		gateIDs = append(gateIDs, p.FinalGate.ID)
	}
	for _, x := range p.Risk.Rules {
		ruleIDs = append(ruleIDs, x.ID)
	}
	for _, x := range p.Approvers {
		approverIDs = append(approverIDs, x.ID)
		for _, id := range x.PlatformIDs {
			platformIDs = append(platformIDs, authority.PlatformIdentityKey(id))
		}
	}
	personas := ids("persona", personaIDs)
	sources := ids("source", sourceIDs)
	checks := ids("check", checkIDs)
	stages := ids("stage", stageIDs)
	ids("rule", ruleIDs)
	ids("approver", approverIDs)
	gates := ids("gate", gateIDs)
	if gates[RiskOverrideGate] {
		f.add(Finding{Code: CodeFloorDuplicate, Ref: "gate:" + RiskOverrideGate})
	}
	seenPlatform := map[string]bool{}
	for _, id := range platformIDs {
		if id == "" || seenPlatform[id] {
			f.add(Finding{Code: CodeFloorDuplicate, Ref: "platform:" + id})
		}
		seenPlatform[id] = true
	}
	// Floor 8: every approver has a platform id, so that separation of duties can compare it with the
	// CI-supplied subject.actors; one public key value belongs to one approver key entry only.
	seenKey := map[string]bool{}
	for _, a := range p.Approvers {
		if len(a.PlatformIDs) == 0 {
			f.add(Finding{Code: CodeFloorNoPlatformID, Ref: "approver:" + a.ID})
		}
		for _, k := range a.PublicKeys {
			if seenKey[k] {
				f.add(Finding{Code: CodeFloorDuplicateKey, Ref: "approver:" + a.ID})
			}
			seenKey[k] = true
		}
	}
	if p.ApprovalMaxAgeDays < 0 || p.ApprovalMaxAgeDays > 365 {
		f.add(Finding{Code: CodeFloorValue, Ref: "approvalMaxAgeDays"})
	}
	if lc := p.Lifecycle; lc.MaxReturns < 0 || lc.MaxReturns > 20 {
		f.add(Finding{Code: CodeFloorValue, Ref: "lifecycle.maxReturns"})
	}
	if lc := p.Lifecycle; lc.ClaimTTLHours < 0 || lc.ClaimTTLHours > 720 {
		f.add(Finding{Code: CodeFloorValue, Ref: "lifecycle.claimTtlHours"})
	}
	switch p.Lifecycle.Sequencing {
	case "", SequencingRecorded, SequencingStrict:
	default:
		f.add(Finding{Code: CodeFloorValue, Ref: "lifecycle.sequencing"})
	}

	// Floor 1: references resolve, at least one stage, acyclic.
	ref := func(ok bool, where, what string) {
		if !ok {
			f.add(Finding{Code: CodeFloorReference, Ref: where + "->" + what})
		}
	}
	for _, x := range p.Personas {
		if len(x.Fills) == 0 {
			f.add(Finding{Code: CodeFloorValue, Ref: "persona:" + x.ID + ".fills"})
		}
		for _, k := range x.Fills {
			if !actorKinds[k] {
				f.add(Finding{Code: CodeFloorValue, Ref: "persona:" + x.ID + ".fills"})
			}
		}
		for _, s := range x.Sources {
			ref(sources[s], "persona:"+x.ID, "source:"+s)
		}
		ref(x.EscalatesTo == "" || x.EscalatesTo == KindHuman || personas[x.EscalatesTo], "persona:"+x.ID, "escalatesTo:"+x.EscalatesTo)
	}
	for _, x := range p.Sources {
		for _, m := range x.MandatoryFor {
			ref(personas[m], "source:"+x.ID, "persona:"+m)
		}
	}
	if len(p.Stages) == 0 {
		f.add(Finding{Code: CodeFloorNoStage})
	}
	reviewed := map[string]bool{}
	for _, x := range p.Stages {
		for _, r := range x.Reviews {
			if r != x.ID {
				reviewed[r] = true
			}
		}
	}
	for _, x := range p.Stages {
		where := "stage:" + x.ID
		ref(personas[x.Persona], where, "persona:"+x.Persona)
		for _, d := range x.DependsOn {
			ref(stages[d], where, "stage:"+d)
		}
		for _, r := range x.Reviews {
			ref(stages[r] && r != x.ID, where, "reviews:"+r)
		}
		for _, t := range tiers {
			for _, c := range x.RequiredChecks.At(t) {
				ref(checks[c], where, "check:"+c)
			}
		}
		if x.Subject != SubjectDeliverable && x.Subject != SubjectTree {
			f.add(Finding{Code: CodeFloorValue, Stage: x.ID, Ref: "subject"})
		}
		// Floor 4: a code producer is reviewed by another stage.
		if x.Subject == SubjectTree && len(x.Reviews) == 0 && !reviewed[x.ID] {
			f.add(Finding{Code: CodeFloorUnreviewed, Stage: x.ID})
		}
		checkGate(&f, x.Gate.ID, x.ID, x.Gate.Mode, x.Gate.MinApprovals, x.Gate.ApproverRoles, p.Approvers)
	}
	if _, cyclic := topoOrder(p.Stages); len(cyclic) > 0 {
		for _, id := range cyclic {
			f.add(Finding{Code: CodeFloorCycle, Stage: id})
		}
	}

	// Floor 2: a human final gate with at least one approval in every tier.
	if fg := p.FinalGate; fg == nil || fg.ID == "" {
		f.add(Finding{Code: CodeFloorFinalGate})
	} else {
		for _, t := range tiers {
			if m := fg.Mode.At(t); m != "" && m != ModeHuman {
				f.add(Finding{Code: CodeFloorFinalGate, GateID: fg.ID, Ref: "mode:" + string(t)})
			}
			if fg.MinApprovals.At(t) < 1 {
				f.add(Finding{Code: CodeFloorFinalGate, GateID: fg.ID, Ref: "minApprovals:" + string(t)})
			}
		}
		human := PerTierMode{ModeHuman, ModeHuman, ModeHuman}
		checkGate(&f, fg.ID, "", human, fg.MinApprovals, fg.ApproverRoles, p.Approvers)
	}

	// Floor 3 and rule values.
	if p.Risk.Default != TierMedium && p.Risk.Default != TierHigh {
		f.add(Finding{Code: CodeFloorRiskDefault})
	}
	for _, r := range p.Risk.Rules {
		if rank(r.Tier) == 0 {
			f.add(Finding{Code: CodeFloorValue, Ref: "rule:" + r.ID + ".tier"})
		}
		if len(r.Paths) == 0 {
			f.add(Finding{Code: CodeFloorPath, Ref: "rule:" + r.ID})
		}
		for _, pat := range r.Paths {
			if !validPattern(pat) {
				f.add(Finding{Code: CodeFloorPath, Path: pat, Ref: "rule:" + r.ID})
			}
		}
	}

	// Floor 5 for the override and policy-owner roles.
	if len(p.Risk.OverrideRoles) == 0 || !anyHeld(p.Approvers, p.Risk.OverrideRoles) {
		f.add(Finding{Code: CodeFloorNoApprover, Ref: "overrideRoles"})
	}
	if len(p.Risk.PolicyOwnerRoles) == 0 || !anyHeld(p.Approvers, p.Risk.PolicyOwnerRoles) {
		f.add(Finding{Code: CodeFloorNoApprover, Ref: "policyOwnerRoles"})
	}

	// Floor 6 needs valid paths to protect.
	if !validPath(policyPath) {
		f.add(Finding{Code: CodeFloorPath, Path: policyPath, Ref: "policyPath"})
	}
	for _, a := range p.Adapters {
		if !validPath(a.Path) {
			f.add(Finding{Code: CodeFloorPath, Path: a.Path, Ref: "adapter"})
		}
	}
	for _, pat := range p.ProtectedPaths {
		if !validPattern(pat) {
			f.add(Finding{Code: CodeFloorPath, Path: pat, Ref: "protectedPaths"})
		}
	}
	return normalize(f.list)
}

// checkGate applies floors 5 and 7 and the mode/count value domains to one gate.
func checkGate(f *findingSet, gateID, stage string, mode PerTierMode, min PerTierInt, roles []string, approvers []Approver) {
	human := false
	prevHuman := false
	for i, t := range tiers {
		m := mode.At(t)
		if !gateModes[m] {
			f.add(Finding{Code: CodeFloorValue, GateID: gateID, Stage: stage, Ref: "mode:" + string(t)})
		}
		if m == ModeHuman {
			human = true
		}
		// Floor 7: never human at a lower tier and auto at a higher one.
		if prevHuman && m == ModeAuto {
			f.add(Finding{Code: CodeFloorMonotonic, GateID: gateID, Stage: stage, Ref: "mode:" + string(t)})
		}
		prevHuman = prevHuman || m == ModeHuman
		if min.At(t) < 0 {
			f.add(Finding{Code: CodeFloorValue, GateID: gateID, Stage: stage, Ref: "minApprovals:" + string(t)})
		}
		if i > 0 && min.At(t) < min.At(tiers[i-1]) {
			f.add(Finding{Code: CodeFloorMonotonic, GateID: gateID, Stage: stage, Ref: "minApprovals:" + string(t)})
		}
	}
	if human && (len(roles) == 0 || !anyHeld(approvers, roles)) {
		f.add(Finding{Code: CodeFloorNoApprover, GateID: gateID, Stage: stage})
	}
}

// normalize sorts findings by code, gate, stage, path, ref and drops duplicates. It never returns nil.
func normalize(in []Finding) []Finding {
	out := make([]Finding, 0, len(in))
	seen := map[Finding]bool{}
	for _, x := range in {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		if a.GateID != b.GateID {
			return a.GateID < b.GateID
		}
		if a.Stage != b.Stage {
			return a.Stage < b.Stage
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Ref != b.Ref {
			return a.Ref < b.Ref
		}
		return a.Detail < b.Detail
	})
	return out
}
