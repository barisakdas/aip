package govern

import (
	"regexp"
	"strconv"
)

var (
	// decisionStatuses lists the statuses each decision kind admits (§2.2). Any other combination is
	// invalid input: a blocking question can only be open or answered, never self-accepted or rejected.
	decisionStatuses = map[string]map[string]bool{
		"blocking-question": {"open": true, "answered": true},
		"assumption":        {"open": true, "accepted": true, "rejected": true},
		"decision":          {"accepted": true},
	}
	pathStatuses  = map[string]bool{"A": true, "M": true, "D": true, "R": true, "T": true}
	checkOutcomes = map[string]bool{"passed": true, "failed": true, "skipped": true, "not_run": true, "unknown": true}
	// platformIDPattern is the platformId scalar of the policy, attestations and subject schemas.
	platformIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$`)
)

// maxActors bounds subject.actors (schema maxItems).
const maxActors = 256

// ChangeDirOf is the only accepted change directory of a change, relative to repoRoot.
func ChangeDirOf(changeID string) string { return ".ai/changes/" + changeID }

// validateInput is govern's share of §5 step 1: presence, phase shape and the value domains semantic rules
// rely on. The caller has already schema-validated the documents; this is defence in depth.
func validateInput(in Input) []Finding {
	var f findingSet
	if in.Phase != PhaseDesign && in.Phase != PhaseMerge {
		f.add(Finding{Code: CodeInPhaseInvalid, Ref: string(in.Phase)})
	}
	if in.Policy == nil {
		f.add(Finding{Code: CodeInPolicyMissing})
	}
	if in.Change == nil {
		f.add(Finding{Code: CodeInChangeMissing})
	}
	if !hex64.MatchString(in.PolicyDigest) {
		f.add(Finding{Code: CodeInPolicyDigest})
	}
	if in.Now.IsZero() {
		f.add(Finding{Code: CodeInNowInvalid})
	}
	switch in.Phase {
	case PhaseMerge:
		if in.Subject == nil {
			f.add(Finding{Code: CodeInSubjectMissing})
		}
		if in.Checks == nil {
			f.add(Finding{Code: CodeInChecksMissing})
		}
	case PhaseDesign:
		if in.Subject != nil {
			f.add(Finding{Code: CodeInSubjectForbidden})
		}
		if in.Checks != nil {
			f.add(Finding{Code: CodeInChecksForbidden})
		}
	}
	if c := in.Change; c != nil {
		bad := func(ref string) { f.add(Finding{Code: CodeInChangeInvalid, Ref: ref}) }
		if !idPattern.MatchString(c.ChangeID) {
			bad("changeId")
		}
		if c.DeclaredRisk != "" && rank(c.DeclaredRisk) == 0 {
			bad("declaredRisk")
		}
		if c.RiskOverride != nil && rank(c.RiskOverride.Tier) == 0 {
			bad("riskOverride.tier")
		}
		seen := map[string]bool{}
		for _, s := range c.Stages {
			if s.Stage == "" || seen[s.Stage] {
				bad("stage:" + s.Stage)
			}
			seen[s.Stage] = true
			if !actorKinds[s.Producer.Kind] || s.Producer.ID == "" {
				bad("stage:" + s.Stage + ".producer")
			}
			if !validPath(s.Deliverable.Path) || !hex64.MatchString(s.Deliverable.SHA256) {
				bad("stage:" + s.Stage + ".deliverable")
			}
			for _, src := range s.Sources {
				if src.SourceID == "" {
					bad("stage:" + s.Stage + ".sources")
				}
			}
		}
		seenDec := map[string]bool{}
		for _, d := range c.Decisions {
			if !idPattern.MatchString(d.ID) || seenDec[d.ID] {
				bad("decision:" + d.ID)
			}
			seenDec[d.ID] = true
			if !decisionStatuses[d.Kind][d.Status] {
				bad("decision:" + d.ID)
			}
		}
		// Event values are checked by the lifecycle replay (LIF-EVENT-INVALID); only the bound is input.
		if len(c.Events) > MaxEvents {
			bad("events")
		}
	}
	if len(in.Parents) > MaxParentPolicies {
		f.add(Finding{Code: CodeInLayerInvalid, Ref: "parentPolicies"})
	}
	for i, lp := range in.Parents {
		if lp.Policy == nil || !hex64.MatchString(lp.SHA256) {
			f.add(Finding{Code: CodeInLayerInvalid, Ref: "layer:" + strconv.Itoa(i)})
		}
	}
	if in.ChangeDir != "" && (!validPath(in.ChangeDir) || in.Change == nil || in.ChangeDir != ChangeDirOf(in.Change.ChangeID)) {
		f.add(Finding{Code: CodeInChangeInvalid, Ref: "changeDir"})
	}
	if s := in.Subject; s != nil {
		bad := func(ref string) { f.add(Finding{Code: CodeInSubjectInvalid, Ref: ref}) }
		if !hex40.MatchString(s.BaseCommit) || !hex40.MatchString(s.HeadCommit) || !hex40.MatchString(s.HeadTree) || !hex40.MatchString(s.ContentTree) {
			bad("commits")
		}
		for _, p := range s.ChangedPaths {
			if !pathStatuses[p.Status] || !validPath(p.Path) {
				bad("path:" + p.Path)
			}
		}
		// actors: 1..256 unique platform ids (§2.4). Without them separation of duties cannot be checked.
		if len(s.Actors) == 0 || len(s.Actors) > maxActors {
			bad("actors")
		}
		seen := map[string]bool{}
		for _, a := range s.Actors {
			if !platformIDPattern.MatchString(a) || seen[a] {
				bad("actors")
			}
			seen[a] = true
		}
		// commits: 1..MaxCommits, oldest first, the last one is the head commit (§2.4).
		if len(s.Commits) == 0 || len(s.Commits) > MaxCommits || s.Commits[len(s.Commits)-1].Commit != s.HeadCommit {
			bad("commits")
		}
		for _, c := range s.Commits {
			if !hex40.MatchString(c.Commit) {
				bad("commits")
			}
			for _, p := range c.ChangedPaths {
				if !pathStatuses[p.Status] || !validPath(p.Path) {
					bad("commits")
				}
			}
		}
	}
	if k := in.Checks; k != nil {
		bad := func(ref string) { f.add(Finding{Code: CodeInChecksInvalid, Ref: ref}) }
		if !hex40.MatchString(k.HeadTree) {
			bad("headTree")
		}
		seen := map[string]bool{}
		for _, r := range k.Results {
			if r.CheckID == "" || seen[r.CheckID] || !checkOutcomes[r.Outcome] {
				bad("check:" + r.CheckID)
			}
			seen[r.CheckID] = true
		}
	}
	return normalize(f.list)
}
