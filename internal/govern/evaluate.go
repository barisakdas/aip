package govern

import (
	"sort"
	"strconv"

	"github.com/barisakdas/aip/internal/authority"
)

// evaluator carries one evaluation. It is built only from input that passed validateInput and the floors.
type evaluator struct {
	in         Input
	p          *Policy
	c          *Change
	stage      map[string]*Stage
	entry      map[string]*ChangeStage
	approver   map[string]*Approver
	order      []string            // stable topological order
	closure    map[string][]string // stage -> itself and every transitive dependsOn stage, sorted
	designable map[string]bool     // deliverable stage whose whole closure is deliverable
	producers  map[string]bool     // every producer id in the change
	// authors are the approver ids whose platform ids appear in subject.actors (merge phase). They never
	// count on any gate of the change: the producer ids are the author's own claim, actors are the CI's.
	authors map[string]bool
	// dependents maps a stage to every stage that transitively depends on it, sorted, itself excluded.
	dependents map[string][]string
	personas   map[string]*Persona
	life       *lifeState            // the replayed event log (§2.7)
	modes      map[string]string     // stage id -> evaluated gate mode
	eligibleBy map[string][]Approval // gate ID -> all eligible approval proofs; tally still counts each approver once
	orders     map[string]string     // stage id -> proof-of-order outcome (§2.7)

	tier         Tier
	risk         RiskResult
	digests      map[string]string
	bindFindings []Finding
	findings     []Finding
	notices      []Finding
	stageCodes   map[string]map[string]bool
	gates        []GateResult
}

// prepare runs §5 steps 1 and 2 and indexes the input. A non-nil finding list means stop.
func prepare(in Input) (*evaluator, []Finding) {
	if fs := validateInput(in); len(fs) > 0 {
		return nil, fs
	}
	if fs := ValidatePolicy(in.Policy, in.PolicyPath); len(fs) > 0 {
		return nil, fs
	}
	// Layers (§2.6): the effective policy may not weaken any parent. Like a floor, this stops evaluation.
	var weakened []Finding
	for i, lp := range in.Parents {
		for _, f := range CheckLayers(lp.Policy, in.Policy) {
			f.Ref = "layer:" + strconv.Itoa(i) + "/" + f.Ref
			weakened = append(weakened, f)
		}
	}
	if len(weakened) > 0 {
		return nil, normalize(weakened)
	}
	e := &evaluator{
		in: in, p: in.Policy, c: in.Change,
		stage: map[string]*Stage{}, entry: map[string]*ChangeStage{}, approver: map[string]*Approver{},
		closure: map[string][]string{}, designable: map[string]bool{}, producers: map[string]bool{},
		authors: map[string]bool{}, digests: map[string]string{}, stageCodes: map[string]map[string]bool{},
		dependents: map[string][]string{}, personas: map[string]*Persona{}, modes: map[string]string{},
		eligibleBy: map[string][]Approval{}, orders: map[string]string{},
	}
	for i := range e.p.Personas {
		e.personas[e.p.Personas[i].ID] = &e.p.Personas[i]
	}
	if in.Phase == PhaseMerge && in.Subject != nil {
		actors := map[string]bool{}
		for _, a := range in.Subject.Actors {
			actors[authority.PlatformIdentityKey(a)] = true
		}
		for _, a := range e.p.Approvers {
			for _, pid := range a.PlatformIDs {
				if actors[authority.PlatformIdentityKey(pid)] {
					e.authors[a.ID] = true
				}
			}
		}
	}
	for i := range e.p.Stages {
		e.stage[e.p.Stages[i].ID] = &e.p.Stages[i]
	}
	for i := range e.c.Stages {
		s := &e.c.Stages[i]
		e.entry[s.Stage] = s
		e.producers[s.Producer.ID] = true
	}
	for i := range e.p.Approvers {
		e.approver[e.p.Approvers[i].ID] = &e.p.Approvers[i]
	}
	e.order, _ = topoOrder(e.p.Stages)
	for _, id := range e.order {
		st := e.stage[id]
		set := map[string]bool{id: true}
		designable := st.Subject == SubjectDeliverable
		for _, d := range st.DependsOn {
			for _, x := range e.closure[d] {
				set[x] = true
			}
			designable = designable && e.designable[d]
		}
		list := make([]string, 0, len(set))
		for x := range set {
			list = append(list, x)
		}
		sort.Strings(list)
		e.closure[id] = list
		e.designable[id] = designable
	}
	for _, id := range e.order {
		for _, x := range e.closure[id] {
			if x != id {
				e.dependents[x] = append(e.dependents[x], id)
			}
		}
	}
	for id := range e.dependents {
		sort.Strings(e.dependents[id])
	}
	return e, nil
}

// inPhase reports whether a stage is evaluated in this phase. Design phase evaluates deliverable stages
// whose transitive dependencies are all deliverable stages.
func (e *evaluator) inPhase(id string) bool {
	return e.in.Phase == PhaseMerge || e.designable[id]
}

func (e *evaluator) add(f Finding) { e.findings = append(e.findings, f) }

// addStage records a finding that belongs to a stage; it counts as that stage's own code.
func (e *evaluator) addStage(f Finding) {
	e.add(f)
	if e.stageCodes[f.Stage] == nil {
		e.stageCodes[f.Stage] = map[string]bool{}
	}
	e.stageCodes[f.Stage][f.Code] = true
}

func (e *evaluator) codesFor(stage string) []string {
	out := []string{}
	for c := range e.stageCodes[stage] {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// gateSpec describes who may approve a gate.
type gateSpec struct {
	id        string
	roles     []string
	producers map[string]bool // approver ids excluded by separation of duties
}

// tally counts the approvals for one gate (§6, the parts govern owns). Order of checks: decision value,
// subject digest, policy digest, known approver, role, separation (actors first, then declared producer
// ids). The first failure becomes a notice.
func (e *evaluator) tally(g gateSpec) (counted []string, rejected bool) {
	digest, bound := e.digests[g.id]
	seen := map[string]bool{}
	for _, a := range e.in.Approvals {
		if a.GateID != g.id {
			continue
		}
		ref := a.Ref
		if ref == "" {
			ref = a.ApproverID
		}
		code := ""
		ap := e.approver[a.ApproverID]
		switch {
		case a.Decision != DecisionApprove && a.Decision != DecisionReject:
			code = CodeAuthDecisionInvalid
		case !bound || a.SubjectDigest != digest:
			code = CodeAuthStaleSubject
		case a.PolicyDigest != e.in.PolicyDigest:
			code = CodeAuthStalePolicy
		case ap == nil:
			code = CodeAuthUnknownApprover
		case !holds(ap, g.roles):
			code = CodeAuthRoleMissing
		case e.authors[a.ApproverID]:
			code = CodeSodApproverIsAuthor
		case g.producers[a.ApproverID]:
			code = CodeSodApproverIsProducer
		case a.Decision == DecisionReject:
			rejected = true
		default:
			e.eligibleBy[g.id] = append(e.eligibleBy[g.id], a)
			if !seen[a.ApproverID] {
				seen[a.ApproverID] = true
				counted = append(counted, a.ApproverID)
			}
		}
		if code != "" {
			e.notices = append(e.notices, Finding{Code: code, GateID: g.id, Ref: ref})
		}
	}
	sort.Strings(counted)
	return counted, rejected
}

func holds(a *Approver, roles []string) bool {
	for _, r := range a.Roles {
		if contains(roles, r) {
			return true
		}
	}
	return false
}

// Evaluate applies §5 in order and returns the verdict. It never panics: an internal failure is reported
// as a blocked result with IN-INTERNAL-ERROR.
func Evaluate(in Input) Result {
	_, r := evaluate(in)
	return r
}

// evaluate is Evaluate that also returns the evaluator (nil when evaluation stopped or failed).
func evaluate(in Input) (ev *evaluator, res Result) {
	defer func() {
		if r := recover(); r != nil {
			ev, res = nil, stopped(in, []Finding{{Code: CodeInInternal}})
		}
	}()
	e, stop := prepare(in)
	if stop != nil {
		return nil, stopped(in, stop)
	}
	e.policyRef()
	e.mergeInputs()
	e.stageDigests()
	e.overrideDigest()
	e.computeRisk()
	e.finalDigest()
	e.decisions()
	e.lifecycle()
	e.stages()
	e.finalGate()
	e.sequencing()
	e.adapters()
	e.strayApprovals()

	r := baseResult(in)
	r.Risk = e.risk
	r.Gates = e.gates
	r.Findings = normalize(e.findings)
	r.Codes = codesOf(r.Findings)
	r.Notices = normalize(append(e.notices, in.Rejected...))
	if len(r.Findings) == 0 {
		r.Result = ResultPass
	}
	return e, r
}

// sequencing computes the proof of order (§2.7); with sequencing strict a violation blocks.
func (e *evaluator) sequencing() {
	e.orders = e.orderAnalysis()
	if e.p.Lifecycle.EffectiveSequencing() != SequencingStrict {
		return
	}
	for _, id := range e.order {
		if e.orders[id] == OrderViolated {
			e.add(Finding{Code: CodeLifOrderCodeBeforeDesign, Stage: id})
		}
	}
}

// policyRef is §5 step 3.
func (e *evaluator) policyRef() {
	ref := e.c.Policy
	if ref.SHA256 != e.in.PolicyDigest || ref.PolicyID != e.p.PolicyID || ref.Revision != e.p.Revision {
		e.add(Finding{Code: CodeChgPolicyStale})
	}
	for _, s := range e.c.Stages {
		if e.stage[s.Stage] == nil {
			e.add(Finding{Code: CodeStgUnknown, Stage: s.Stage})
		}
	}
}

// mergeInputs is §5 step 4 (the repoRoot confinement belongs to the loader).
func (e *evaluator) mergeInputs() {
	if e.in.Phase != PhaseMerge {
		return
	}
	if e.in.Subject.Dirty {
		e.add(Finding{Code: CodeSubjDirty})
	}
	if e.in.Checks.HeadTree != e.in.Subject.HeadTree {
		e.add(Finding{Code: CodeChkStale})
	}
	if !e.recordAdded() {
		e.add(Finding{Code: CodeChgRecordNotNew, Path: ChangeDirOf(e.c.ChangeID)})
	}
}

// recordAdded reports that the change adds its own change file: some change file of this change
// (change.yaml|.yml|.json in .ai/changes/<changeId>) is listed with status A and none with another
// status. A change record that already exists on the target branch belongs to an earlier pull request;
// reusing it would reuse its deliverable-only approvals (analysis, design) for new code.
func (e *evaluator) recordAdded() bool {
	d := ChangeDirOf(e.c.ChangeID) + "/"
	added := false
	for _, cp := range e.in.Subject.ChangedPaths {
		switch cp.Path {
		case d + "change.yaml", d + "change.yml", d + "change.json":
			if cp.Status != "A" {
				return false
			}
			added = true
		}
	}
	return added
}

// decisions is §5 step 6. A decision naming a policy stage counts as that stage's own code.
func (e *evaluator) decisions() {
	for _, d := range e.c.Decisions {
		known := d.Stage != "" && e.stage[d.Stage] != nil
		if d.Stage != "" && !known {
			e.add(Finding{Code: CodeDecStageUnknown, Stage: d.Stage, Ref: d.ID})
		}
		code := ""
		switch {
		case d.Kind == "blocking-question" && d.Status == "open":
			code = CodeDecBlockingOpen
		case d.Kind == "assumption" && d.Status == "rejected":
			code = CodeDecAssumptionRejected
		case d.Kind == "assumption" && d.Status == "open" && e.in.Phase == PhaseMerge:
			code = CodeDecAssumptionOpen
		}
		if code == "" {
			continue
		}
		f := Finding{Code: code, Stage: d.Stage, Ref: d.ID}
		if known {
			e.addStage(f)
		} else {
			e.add(f)
		}
	}
}

// escalated reports a blocking question naming the stage. Every status a blocking question may hold
// (open, answered) escalates: the answer binds only through the human gate's decisions:<stage> item.
func (e *evaluator) escalated(stage string) bool {
	for _, d := range e.c.Decisions {
		if d.Kind == "blocking-question" && d.Stage == stage {
			return true
		}
	}
	return false
}

// stages is §5 step 7.
func (e *evaluator) stages() {
	results := map[string]string{}
	if e.in.Checks != nil {
		for _, r := range e.in.Checks.Results {
			results[r.CheckID] = r.Outcome
		}
	}
	personas := e.personas
	for _, id := range e.order {
		st := e.stage[id]
		g := GateResult{GateID: st.Gate.ID, Stage: id, Status: StatusNotEvaluated, Codes: []string{}}
		if !e.inPhase(id) {
			e.gates = append(e.gates, g)
			continue
		}
		at := func(code, ref string) { e.addStage(Finding{Code: code, Stage: id, Ref: ref}) }
		ent := e.entry[id]
		if ent == nil {
			at(CodeStgMissing, "")
		} else {
			fs, ok := e.in.Deliverables[id]
			switch {
			case !ok || !fs.Exists:
				at(CodeStgDeliverableMissing, ent.Deliverable.Path)
			case fs.SHA256 != ent.Deliverable.SHA256:
				at(CodeStgDigestMismatch, ent.Deliverable.Path)
			}
			persona := personas[st.Persona]
			if !contains(persona.Fills, ent.Producer.Kind) {
				at(CodePerFillNotAllowed, ent.Producer.Kind)
			}
			cited := map[string]bool{}
			for _, s := range ent.Sources {
				cited[s.SourceID] = true
				if !contains(persona.Sources, s.SourceID) {
					at(CodeSrcNotAllowed, s.SourceID)
				}
			}
			for _, s := range e.p.Sources {
				if contains(s.MandatoryFor, persona.ID) && !cited[s.ID] {
					at(CodeSrcMandatoryMissing, s.ID)
				}
			}
			for _, r := range st.Reviews {
				if re := e.entry[r]; re != nil && re.Producer.ID == ent.Producer.ID {
					at(CodeSodReviewerIsAuthor, r)
				}
			}
		}
		for _, d := range st.DependsOn {
			if len(e.stageCodes[d]) > 0 {
				at(CodeStgDependencyBlocked, d)
			}
		}
		if e.in.Phase == PhaseMerge {
			for _, c := range st.RequiredChecks.At(e.tier) {
				outcome, ok := results[c]
				if !ok {
					at(CodeChkMissing, c)
				} else if outcome != "passed" {
					at(CodeChkNotPassed, c)
				}
			}
		}

		g.Mode = ModeAuto
		// A stage returned more than lifecycle.maxReturns times is human at every tier (§2.7).
		g.Returns = e.returnsOf(id)
		if st.Gate.Mode.At(e.tier) == ModeHuman || (ent != nil && ent.Escalate) || e.escalated(id) || e.returnLimit(id) {
			g.Mode = ModeHuman
		}
		e.modes[id] = g.Mode
		bound := map[string]bool{}
		for _, s := range e.closure[id] {
			if x := e.entry[s]; x != nil {
				bound[x.Producer.ID] = true
			}
		}
		counted, rejected := e.tally(gateSpec{id: st.Gate.ID, roles: st.Gate.ApproverRoles, producers: bound})
		g.Approvals = len(counted)
		if g.Mode == ModeHuman {
			g.Required = max(1, st.Gate.MinApprovals.At(e.tier))
			if g.Approvals < g.Required {
				e.addStage(Finding{Code: CodeGateApprovalsMissing, GateID: st.Gate.ID, Stage: id})
			}
		}
		if rejected {
			e.addStage(Finding{Code: CodeGateRejected, GateID: st.Gate.ID, Stage: id})
		}
		g.Codes = e.codesFor(id)
		g.Status = StatusPassed
		if len(g.Codes) > 0 {
			g.Status = StatusBlocked
		}
		e.gates = append(e.gates, g)
	}
}

// finalGate is §5 step 8.
func (e *evaluator) finalGate() {
	fg := e.p.FinalGate
	g := GateResult{GateID: fg.ID, Status: StatusNotEvaluated, Codes: []string{}}
	if e.in.Phase != PhaseMerge {
		e.gates = append(e.gates, g)
		return
	}
	g.Mode = ModeHuman
	counted, rejected := e.tally(gateSpec{id: fg.ID, roles: fg.ApproverRoles, producers: e.producers})
	g.Approvals = len(counted)
	g.Required = max(1, fg.MinApprovals.At(e.tier))
	var own []Finding
	if g.Approvals < g.Required {
		own = append(own, Finding{Code: CodeGateApprovalsMissing, GateID: fg.ID})
	}
	if rejected {
		own = append(own, Finding{Code: CodeGateRejected, GateID: fg.ID})
	}
	if e.risk.PolicyChange {
		owner := false
		for _, id := range counted {
			owner = owner || holds(e.approver[id], e.p.Risk.PolicyOwnerRoles)
		}
		if !owner {
			own = append(own, Finding{Code: CodeGatePolicyOwnerMissing, GateID: fg.ID})
		}
	}
	for _, f := range own {
		e.add(f)
	}
	g.Codes = codesOf(own)
	g.Status = StatusPassed
	if len(own) > 0 {
		g.Status = StatusBlocked
	}
	e.gates = append(e.gates, g)
}

// DetailHeadPolicy is the detail of ADP-STALE in a pull request that changes the policy file: the
// adapter must carry the digest of the policy file in the head, the policy that is trusted after merge.
const DetailHeadPolicy = "head-policy"

// adapterDigest is the digest every adapter must carry (§5 step 9): the digest of the policy file as it
// is in the head when the pull request changes the policy's own path (status other than D) and the head
// holds that file, otherwise the digest of the trusted (base) policy. The head bytes are only hashed;
// the verdict is still judged by the trusted policy.
func (e *evaluator) adapterDigest() (string, string) {
	if e.in.Subject == nil || !e.in.HeadPolicy.Exists {
		return e.in.PolicyDigest, ""
	}
	for _, c := range e.in.Subject.ChangedPaths {
		if c.Path == e.in.PolicyPath && c.Status != "D" {
			return e.in.HeadPolicy.SHA256, DetailHeadPolicy
		}
	}
	return e.in.PolicyDigest, ""
}

// adapters is §5 step 9. An adapter the loader did not report at all fails closed with ADP-NOT-SUPPLIED.
func (e *evaluator) adapters() {
	if e.in.Phase != PhaseMerge {
		return
	}
	want, detail := e.adapterDigest()
	for _, a := range e.p.Adapters {
		fs, ok := e.in.Adapters[a.Path]
		switch {
		case !ok:
			e.add(Finding{Code: CodeAdpNotSupplied, Path: a.Path})
		case fs.Exists && (fs.SHA256 == "" || fs.SHA256 != want):
			e.add(Finding{Code: CodeAdpStale, Path: a.Path, Detail: detail})
		}
	}
}

// strayApprovals reports approvals for a gate the policy does not define (or risk-override without an
// override request). Approvals for a defined gate that this phase does not evaluate are ignored.
func (e *evaluator) strayApprovals() {
	known := map[string]bool{e.p.FinalGate.ID: true}
	for _, s := range e.p.Stages {
		known[s.Gate.ID] = true
	}
	if e.c.RiskOverride != nil {
		known[RiskOverrideGate] = true
	}
	for _, a := range e.in.Approvals {
		if !known[a.GateID] {
			ref := a.Ref
			if ref == "" {
				ref = a.ApproverID
			}
			e.notices = append(e.notices, Finding{Code: CodeAuthWrongChange, GateID: a.GateID, Ref: ref})
		}
	}
}
