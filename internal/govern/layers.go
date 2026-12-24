package govern

// CheckLayers applies the no-weakening rule of §2.6 to one parent policy layer and the effective
// (child) policy. It returns one POL-LAYER-WEAKENED finding per weakened element, Ref naming the element
// ("stage:design.gate.minApprovals.high", "protectedPaths:.github/", ...), sorted and unique; an empty
// result means the child keeps every requirement of the parent. The parent is only schema-valid (floors
// apply to the effective policy alone), so duplicate ids are tolerated: the first child entry of an id
// is the one compared. A nil policy is IN-POLICY-LAYER-INVALID.
func CheckLayers(parent, child *Policy) []Finding {
	if parent == nil || child == nil {
		return []Finding{{Code: CodeInLayerInvalid}}
	}
	var f findingSet
	weak := func(ref string) { f.add(Finding{Code: CodePolLayerWeakened, Ref: ref}) }

	personas := map[string]*Persona{}
	for i := range child.Personas {
		if _, dup := personas[child.Personas[i].ID]; !dup {
			personas[child.Personas[i].ID] = &child.Personas[i]
		}
	}
	parentSources := map[string]bool{}
	for _, s := range parent.Sources {
		parentSources[s.ID] = true
	}
	for _, pp := range parent.Personas {
		ref := "persona:" + pp.ID
		cp := personas[pp.ID]
		if cp == nil {
			weak(ref)
			continue
		}
		if !subset(cp.Fills, pp.Fills) {
			weak(ref + ".fills")
		}
		// A child persona may use a source the parent does not know, never a parent source the parent
		// did not allow it.
		for _, s := range cp.Sources {
			if parentSources[s] && !contains(pp.Sources, s) {
				weak(ref + ".sources")
				break
			}
		}
	}

	sources := map[string]*Source{}
	for i := range child.Sources {
		if _, dup := sources[child.Sources[i].ID]; !dup {
			sources[child.Sources[i].ID] = &child.Sources[i]
		}
	}
	for _, ps := range parent.Sources {
		ref := "source:" + ps.ID
		cs := sources[ps.ID]
		switch {
		case cs == nil, cs.System != ps.System, cs.Transport != ps.Transport, cs.Access != ps.Access, cs.AuthorityClass != ps.AuthorityClass:
			weak(ref)
		case !subset(ps.MandatoryFor, cs.MandatoryFor):
			weak(ref + ".mandatoryFor")
		}
	}

	checks := map[string]bool{}
	for _, c := range child.Checks {
		checks[c.ID] = true
	}
	for _, c := range parent.Checks {
		if !checks[c.ID] {
			weak("check:" + c.ID)
		}
	}

	stages := map[string]*Stage{}
	for i := range child.Stages {
		if _, dup := stages[child.Stages[i].ID]; !dup {
			stages[child.Stages[i].ID] = &child.Stages[i]
		}
	}
	for _, ps := range parent.Stages {
		ref := "stage:" + ps.ID
		cs := stages[ps.ID]
		if cs == nil {
			weak(ref)
			continue
		}
		if cs.Persona != ps.Persona {
			weak(ref + ".persona")
		}
		if cs.Subject != ps.Subject {
			weak(ref + ".subject")
		}
		if !subset(ps.DependsOn, cs.DependsOn) {
			weak(ref + ".dependsOn")
		}
		if !subset(ps.Reviews, cs.Reviews) {
			weak(ref + ".reviews")
		}
		for _, t := range tiers {
			if !subset(ps.RequiredChecks.At(t), cs.RequiredChecks.At(t)) {
				weak(ref + ".requiredChecks." + string(t))
			}
		}
		layerGate(weak, ref+".gate", ps.Gate.Mode, cs.Gate.Mode, ps.Gate.MinApprovals, cs.Gate.MinApprovals,
			ps.Gate.ApproverRoles, cs.Gate.ApproverRoles)
	}
	if pf := parent.FinalGate; pf != nil {
		if cf := child.FinalGate; cf == nil {
			weak("finalGate")
		} else {
			layerGate(weak, "finalGate", pf.Mode, cf.Mode, pf.MinApprovals, cf.MinApprovals, pf.ApproverRoles, cf.ApproverRoles)
		}
	}

	if rank(child.Risk.Default) < rank(parent.Risk.Default) {
		weak("risk.default")
	}
	rules := map[string]*RiskRule{}
	for i := range child.Risk.Rules {
		if _, dup := rules[child.Risk.Rules[i].ID]; !dup {
			rules[child.Risk.Rules[i].ID] = &child.Risk.Rules[i]
		}
	}
	for _, pr := range parent.Risk.Rules {
		ref := "rule:" + pr.ID
		cr := rules[pr.ID]
		switch {
		case cr == nil:
			weak(ref)
			continue
		case rank(cr.Tier) < rank(pr.Tier):
			weak(ref + ".tier")
		}
		if !subset(pr.Paths, cr.Paths) {
			weak(ref + ".paths")
		}
	}
	// A rule the parent does not know may raise a tier, never set one below the parent's default:
	// otherwise a child rule matching everything would undo the default.
	parentRules := map[string]bool{}
	for _, pr := range parent.Risk.Rules {
		parentRules[pr.ID] = true
	}
	for _, cr := range child.Risk.Rules {
		if !parentRules[cr.ID] && rank(cr.Tier) < rank(parent.Risk.Default) {
			weak("rule:" + cr.ID + ".tier")
		}
	}
	for _, p := range parent.ProtectedPaths {
		if !contains(child.ProtectedPaths, p) {
			weak("protectedPaths:" + p)
		}
	}
	if !rolesWithin(parent.Risk.OverrideRoles, child.Risk.OverrideRoles) {
		weak("risk.overrideRoles")
	}
	if !rolesWithin(parent.Risk.PolicyOwnerRoles, child.Risk.PolicyOwnerRoles) {
		weak("risk.policyOwnerRoles")
	}
	if child.MaxApprovalAgeDays() > parent.MaxApprovalAgeDays() {
		weak("approvalMaxAgeDays")
	}
	// Lifecycle (§2.7): no more returns before a gate turns human, no longer claim lifetime, and a
	// parent's strict sequencing stays strict.
	if child.Lifecycle.EffectiveMaxReturns() > parent.Lifecycle.EffectiveMaxReturns() {
		weak("lifecycle.maxReturns")
	}
	if child.Lifecycle.EffectiveClaimTTLHours() > parent.Lifecycle.EffectiveClaimTTLHours() {
		weak("lifecycle.claimTtlHours")
	}
	if parent.Lifecycle.EffectiveSequencing() == SequencingStrict && child.Lifecycle.EffectiveSequencing() != SequencingStrict {
		weak("lifecycle.sequencing")
	}
	for _, a := range parent.Adapters {
		found := false
		for _, c := range child.Adapters {
			found = found || c.Path == a.Path
		}
		if !found {
			weak("adapter:" + a.Path)
		}
	}
	layerApprovers(weak, parent, child)
	return normalize(f.list)
}

// layerGate compares one gate: a human mode stays human, minApprovals never drops, and the approver
// roles stay within the parent's (a parent gate naming no role leaves the roles to the child).
func layerGate(weak func(string), ref string, pm, cm PerTierMode, pmin, cmin PerTierInt, proles, croles []string) {
	for _, t := range tiers {
		if pm.At(t) == ModeHuman && cm.At(t) != ModeHuman {
			weak(ref + ".mode." + string(t))
		}
		if cmin.At(t) < pmin.At(t) {
			weak(ref + ".minApprovals." + string(t))
		}
	}
	if !rolesWithin(proles, croles) {
		weak(ref + ".approverRoles")
	}
}

// layerApprovers: when the parent declares approvers, every child approver holding a role that a parent
// role list names must be that parent approver, with the same key set, the same platform ids and that
// role. A parent without approvers (an organization layer leaving people to lower layers) constrains
// none.
func layerApprovers(weak func(string), parent, child *Policy) {
	if len(parent.Approvers) == 0 {
		return
	}
	used := map[string]bool{}
	mark := func(roles []string) {
		for _, r := range roles {
			used[r] = true
		}
	}
	for _, s := range parent.Stages {
		mark(s.Gate.ApproverRoles)
	}
	if parent.FinalGate != nil {
		mark(parent.FinalGate.ApproverRoles)
	}
	mark(parent.Risk.OverrideRoles)
	mark(parent.Risk.PolicyOwnerRoles)
	known := map[string]*Approver{}
	for i := range parent.Approvers {
		if _, dup := known[parent.Approvers[i].ID]; !dup {
			known[parent.Approvers[i].ID] = &parent.Approvers[i]
		}
	}
	for _, ca := range child.Approvers {
		var held []string
		for _, r := range ca.Roles {
			if used[r] {
				held = append(held, r)
			}
		}
		if len(held) == 0 {
			continue
		}
		pa := known[ca.ID]
		if pa == nil || !sameSet(pa.PublicKeys, ca.PublicKeys) || !sameSet(pa.PlatformIDs, ca.PlatformIDs) || !subset(held, pa.Roles) {
			weak("approver:" + ca.ID)
		}
	}
}

// rolesWithin reports child ⊆ parent; an empty parent list does not constrain.
func rolesWithin(parent, child []string) bool { return len(parent) == 0 || subset(child, parent) }

// subset reports that every element of a is in b.
func subset(a, b []string) bool {
	for _, x := range a {
		if !contains(b, x) {
			return false
		}
	}
	return true
}

func sameSet(a, b []string) bool { return subset(a, b) && subset(b, a) }
