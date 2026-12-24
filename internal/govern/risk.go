package govern

import (
	"sort"
	"strings"
)

// protected reports floor 6 and protectedPaths: the policy file, every adapter path and every path matching
// a protectedPaths pattern.
func (e *evaluator) protected(path string) bool {
	if path == e.in.PolicyPath {
		return true
	}
	for _, a := range e.p.Adapters {
		if a.Path == path {
			return true
		}
	}
	for _, pat := range e.p.ProtectedPaths {
		if MatchPath(pat, path) {
			return true
		}
	}
	return false
}

// computeRisk is §4 (§5 step 5). It sets e.tier and e.risk and, when the change requests an override in
// merge phase, records the risk-override gate.
func (e *evaluator) computeRisk() {
	def := e.p.Risk.Default
	declared := e.c.DeclaredRisk
	e.risk = RiskResult{Paths: []PathRisk{}}
	if e.in.Phase != PhaseMerge {
		// No diff: the higher of declaredRisk and the default. An override cannot apply without a subject.
		e.tier = maxTier(def, declared)
		e.risk.Tier = e.tier
		return
	}

	unique := map[string]bool{}
	var paths []string
	for _, cp := range e.in.Subject.ChangedPaths {
		if !unique[cp.Path] {
			unique[cp.Path] = true
			paths = append(paths, cp.Path)
		}
	}
	sort.Strings(paths)
	overall := Tier("")
	ruleCeiling := 0 // highest matched rule rank over all paths, for override eligibility
	for _, path := range paths {
		if e.changeRecord(path) {
			e.risk.Paths = append(e.risk.Paths, PathRisk{Path: path, Rules: []string{}, ChangeRecord: true})
			continue
		}
		if e.foreignRecord(path) {
			e.add(Finding{Code: CodeChgForeignRecord, Path: path})
		}
		top := 0
		var rules []string
		for _, r := range e.p.Risk.Rules {
			matched := false
			for _, pat := range r.Paths {
				matched = matched || MatchPath(pat, path)
			}
			if !matched {
				continue
			}
			switch rr := rank(r.Tier); {
			case rr > top:
				top, rules = rr, []string{r.ID}
			case rr == top:
				rules = append(rules, r.ID)
			}
		}
		ruleCeiling = max(ruleCeiling, top)
		t := def
		if top > 0 {
			t = tiers[top-1]
		}
		pr := PathRisk{Path: path, Rules: []string{}}
		if e.protected(path) {
			t = TierHigh
			pr.Protected = true
			e.risk.PolicyChange = true
		}
		if top > 0 && rank(t) == top {
			sort.Strings(rules)
			pr.Rules = rules
		}
		pr.Tier = t
		e.risk.Paths = append(e.risk.Paths, pr)
		overall = maxTier(overall, t)
	}
	if overall == "" {
		overall = def
	}
	computed := maxTier(overall, declared)
	e.tier = computed
	e.risk.Tier = computed

	o := e.c.RiskOverride
	if o == nil {
		return
	}
	e.risk.Computed = computed
	g := GateResult{GateID: RiskOverrideGate, Mode: ModeHuman, Status: StatusNotEvaluated, Codes: []string{}}
	defer func() { e.gates = append(e.gates, g) }()
	if rank(o.Tier) >= rank(computed) {
		// An override never needs authority to keep or raise the tier.
		e.tier = maxTier(computed, o.Tier)
		e.risk.Tier = e.tier
		e.risk.Override = OverrideNotLowering
		return
	}
	// Refused when a changed path matched a rule above the override tier, when the change touches a
	// protected path, or when it would go below the requester's own declaredRisk.
	if ruleCeiling > rank(o.Tier) || e.risk.PolicyChange || rank(declared) > rank(o.Tier) {
		e.risk.Override = OverrideRefused
		e.add(Finding{Code: CodeRiskOverrideRefused, GateID: RiskOverrideGate})
		g.Status, g.Codes = StatusBlocked, []string{CodeRiskOverrideRefused}
		return
	}
	counted, rejected := e.tally(gateSpec{id: RiskOverrideGate, roles: e.p.Risk.OverrideRoles, producers: e.producers})
	g.Approvals, g.Required = len(counted), 1
	if len(counted) < 1 || rejected {
		e.risk.Override = OverrideUnauthorized
		e.add(Finding{Code: CodeRiskOverrideUnauthorized, GateID: RiskOverrideGate})
		g.Status, g.Codes = StatusBlocked, []string{CodeRiskOverrideUnauthorized}
		return
	}
	e.tier = o.Tier
	e.risk.Tier = o.Tier
	e.risk.Override = OverrideApplied
	g.Status = StatusPassed
}

// changeRecord reports a change-record path of this change (§4 step 0): the change file
// (change.yaml|.yml|.json), a declared deliverable, or an approval file approvals/<name>.json directly in
// the change directory .ai/changes/<changeId>. Writing those must not raise the tier by itself; every
// other path in the change directory is ordinary code. A protected path is never excluded.
func (e *evaluator) changeRecord(path string) bool {
	d := ChangeDirOf(e.c.ChangeID) + "/"
	rel, ok := strings.CutPrefix(path, d)
	if !ok || e.protected(path) {
		return false
	}
	switch rel {
	case "change.yaml", "change.yml", "change.json":
		return true
	}
	for _, s := range e.c.Stages {
		if s.Deliverable.Path == rel {
			return true
		}
	}
	name, ok := strings.CutPrefix(rel, "approvals/")
	return ok && name != "" && !strings.Contains(name, "/") && strings.HasSuffix(name, ".json")
}

// foreignRecord reports a path inside another change's directory .ai/changes/<other>/...: one pull
// request carries one change record (CHG-FOREIGN-RECORD), which also stops approvals smuggled into
// another change's directory.
func (e *evaluator) foreignRecord(path string) bool {
	rest, ok := strings.CutPrefix(path, ".ai/changes/")
	if !ok {
		return false
	}
	dir, below, ok := strings.Cut(rest, "/")
	return ok && below != "" && dir != e.c.ChangeID
}
