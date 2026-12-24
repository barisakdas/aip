package govern

import (
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Lifecycle event types, stage states, sequencing modes and order outcomes (§2.7).
const (
	EventClaim   = "claim"
	EventHandoff = "handoff"
	EventRelease = "release"
	EventSubmit  = "submit"
	EventReturn  = "return"
	EventReopen  = "reopen"

	StatePending   = "pending"
	StateClaimed   = "claimed"
	StateSubmitted = "submitted"
	StateReturned  = "returned"

	SequencingRecorded = "recorded"
	SequencingStrict   = "strict"

	OrderOK            = "ok"
	OrderViolated      = "violated"
	OrderNotApplicable = "not-applicable"

	// MaxEvents bounds the event log, MaxCommits the subject's commit list.
	MaxEvents  = 2000
	MaxCommits = 2000
	// MaxReasonRunes bounds an event reason (as the approval reason, §2.3).
	MaxReasonRunes = 500
)

// LIF-EVENT-INVALID details (§2.7): which rule the first invalid event broke. The set is closed; the
// parametrised values are DetailState+<state>, DetailDependency+<stageId>, DetailFieldRequired+<field>
// and DetailFieldForbidden+<field>.
const (
	DetailLogTooLong        = "log-too-long"
	DetailSeq               = "seq"
	DetailPrev              = "prev"
	DetailType              = "type"
	DetailStageUnknown      = "stage-unknown"
	DetailActor             = "actor"
	DetailTo                = "to"
	DetailTargetUnknown     = "target-unknown"
	DetailDigestFormat      = "digest-format"
	DetailTimeFormat        = "time-format"
	DetailTimeOrder         = "time-order"
	DetailTimeFuture        = "time-future"
	DetailFieldRequired     = "field-required:"
	DetailFieldForbidden    = "field-forbidden:"
	DetailReasonRequired    = "reason-required"
	DetailReasonInvalid     = "reason-invalid"
	DetailNotHolder         = "not-holder"
	DetailState             = "state:"
	DetailDependency        = "dependency:"
	DetailClaimNotStale     = "claim-not-stale"
	DetailHandoffToSelf     = "handoff-to-self"
	DetailTargetNotUpstream = "target-not-upstream"
	DetailTargetNotSubmit   = "target-not-submitted"
	DetailNotLastSubmitter  = "not-last-submitter"
)

// EventClockSkew is how far an event's time may lie after the request's now.
const EventClockSkew = 5 * time.Minute

// ZeroPrev is the prev value of the first event.
var ZeroPrev = strings.Repeat("0", 64)

var eventTypes = map[string]bool{EventClaim: true, EventHandoff: true, EventRelease: true, EventSubmit: true, EventReturn: true, EventReopen: true}

// EventLine is the canonical line of an event (§3): the domain line "AIP-G1-EVENT\n", then seq, type,
// stage, actor.kind, actor.id, actor.tool, at, to.kind, to.id, to.tool, target, reason,
// deliverableSha256 and prev, joined by one TAB each (an absent optional field is the empty string),
// ended by one LF. No accepted value contains TAB or LF.
func EventLine(ev Event) string {
	to := Actor{}
	if ev.To != nil {
		to = *ev.To
	}
	return "AIP-G1-EVENT\n" + strings.Join([]string{strconv.FormatInt(ev.Seq, 10), ev.Type, ev.Stage, ev.Actor.Kind, ev.Actor.ID,
		ev.Actor.Tool, ev.At, to.Kind, to.ID, to.Tool, ev.Target, ev.Reason, ev.DeliverableSHA256, ev.Prev}, "\t") + "\n"
}

// EventDigest is the SHA-256 of an event's canonical line, lowercase hex; the next event's prev.
func EventDigest(ev Event) string { return hexSum(EventLine(ev)) }

// NextLink returns the seq and prev the next event appended to log must carry.
func NextLink(log []Event) (int64, string) {
	if len(log) == 0 {
		return 1, ZeroPrev
	}
	return int64(len(log)) + 1, EventDigest(log[len(log)-1])
}

// StageLife is the replayed state of one stage.
type StageLife struct {
	State      string
	Holder     *Actor
	Returns    int // times the stage went from submitted to returned
	LastSeq    int64
	LastAt     string
	LastSubmit *Event
	before     string    // state before the current claim (pending or returned)
	claimAt    time.Time // time of the current claim or of the last handoff
	submitters map[string]bool
}

// lifeState is the replay of a change's event log.
type lifeState struct {
	invalid  int    // 1-based position of the first invalid event; 0 when the log is valid
	detail   string // the Detail* value of the rule the first invalid event broke
	stages   map[string]*StageLife
	findings []Finding
	byEvent  map[int][]Finding // non-stopping findings caused by the event at a position
}

func (l *lifeState) valid() bool { return l != nil && l.invalid == 0 }

// invalidFinding is the LIF-EVENT-INVALID finding of an invalid log: position and broken rule.
func (l *lifeState) invalidFinding() Finding {
	return Finding{Code: CodeLifEventInvalid, Ref: strconv.Itoa(l.invalid), Detail: l.detail}
}

func validReason(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	n := 0
	for _, r := range s {
		n++
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return false
		}
	}
	return n >= 1 && n <= MaxReasonRunes
}

func validActor(a Actor) bool {
	return actorKinds[a.Kind] && idPattern.MatchString(a.ID) && (a.Tool == "" || idPattern.MatchString(a.Tool))
}

// ParseEventTime parses a §2 time scalar (RFC 3339, UTC, "Z").
func ParseEventTime(s string) (time.Time, bool) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil
}

// affected lists the stages an event concerns, sorted: its own stage, and for return the target and
// every stage that transitively depends on it, for reopen every stage that transitively depends on the
// reopened one. events:<stageId> binds exactly the events concerning the stage.
func (e *evaluator) affected(ev Event) []string {
	set := map[string]bool{ev.Stage: true}
	root := ""
	switch ev.Type {
	case EventReturn:
		root = ev.Target
	case EventReopen:
		root = ev.Stage
	}
	if root != "" {
		set[root] = true
		for _, d := range e.dependents[root] {
			set[d] = true
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// eventsDigest frames the events concerning a stage (§3): "AIP-G1-EVENTS\n", the stage id and "\n", then
// per concerning event, in log order, the SHA-256 of its canonical line and "\n".
func (e *evaluator) eventsDigest(stage string) string {
	var b strings.Builder
	b.WriteString("AIP-G1-EVENTS\n" + stage + "\n")
	for _, ev := range e.c.Events {
		if contains(e.affected(ev), stage) {
			b.WriteString(EventDigest(ev) + "\n")
		}
	}
	return hexSum(b.String())
}

// replay applies §2.7 to the event log. It stops at the first event that breaks a rule.
func (e *evaluator) replay() {
	l := &lifeState{stages: map[string]*StageLife{}, byEvent: map[int][]Finding{}}
	for _, id := range e.order {
		l.stages[id] = &StageLife{State: StatePending, submitters: map[string]bool{}}
	}
	e.life = l
	if len(e.c.Events) > MaxEvents {
		l.invalid, l.detail = MaxEvents+1, DetailLogTooLong
		return
	}
	ttl := time.Duration(e.p.Lifecycle.EffectiveClaimTTLHours()) * time.Hour
	limit := e.in.Now.Add(EventClockSkew)
	prev := ZeroPrev
	var last time.Time
	for i, ev := range e.c.Events {
		pos := i + 1
		at, detail := e.checkEvent(ev, pos, prev, last, limit)
		if detail == "" {
			detail = e.apply(ev, pos, at, ttl)
		}
		if detail != "" {
			l.invalid, l.detail = pos, detail
			return
		}
		prev, last = EventDigest(ev), at
	}
}

// presence checks a field that type want requires and every other type forbids; it returns the
// field-required or field-forbidden detail, or "".
func presence(typ, want string, present bool, field string) string {
	switch {
	case typ == want && !present:
		return DetailFieldRequired + field
	case typ != want && present:
		return DetailFieldForbidden + field
	}
	return ""
}

// checkEvent checks one event's own fields: position, chain, type, stage, actor, time and the fields
// its type requires or forbids. It returns the Detail* value of the first rule broken, or "".
func (e *evaluator) checkEvent(ev Event, pos int, prev string, last, limit time.Time) (time.Time, string) {
	at, ok := ParseEventTime(ev.At)
	switch {
	case ev.Seq != int64(pos):
		return at, DetailSeq
	case ev.Prev != prev:
		return at, DetailPrev
	case !eventTypes[ev.Type]:
		return at, DetailType
	case e.stage[ev.Stage] == nil:
		return at, DetailStageUnknown
	case !validActor(ev.Actor):
		return at, DetailActor
	case !ok:
		return at, DetailTimeFormat
	case at.Before(last):
		return at, DetailTimeOrder
	case at.After(limit):
		return at, DetailTimeFuture
	}
	if d := presence(ev.Type, EventHandoff, ev.To != nil, "to"); d != "" {
		return at, d
	}
	if ev.To != nil && !validActor(*ev.To) {
		return at, DetailTo
	}
	if d := presence(ev.Type, EventReturn, ev.Target != "", "target"); d != "" {
		return at, d
	}
	if ev.Target != "" && e.stage[ev.Target] == nil {
		return at, DetailTargetUnknown
	}
	if d := presence(ev.Type, EventSubmit, ev.DeliverableSHA256 != "", "deliverableSha256"); d != "" {
		return at, d
	}
	if ev.DeliverableSHA256 != "" && !hex64.MatchString(ev.DeliverableSHA256) {
		return at, DetailDigestFormat
	}
	if ev.Reason != "" && !validReason(ev.Reason) {
		return at, DetailReasonInvalid
	}
	switch ev.Type {
	case EventHandoff, EventRelease, EventReturn, EventReopen:
		if ev.Reason == "" {
			return at, DetailReasonRequired
		}
	}
	return at, ""
}

// apply is the state machine of §2.7 for one event whose fields are valid. It returns the Detail* value
// of the rule the event breaks, or "" after applying it.
func (e *evaluator) apply(ev Event, pos int, at time.Time, ttl time.Duration) string {
	l := e.life
	s := l.stages[ev.Stage]
	st := e.stage[ev.Stage]
	held := s.State == StateClaimed && s.Holder != nil && s.Holder.ID == ev.Actor.ID
	// notHeld is the detail of an event only the holder may issue: the stage is not claimed, or another
	// actor holds it.
	notHeld := DetailNotHolder
	if s.State != StateClaimed {
		notHeld = DetailState + s.State
	}
	switch ev.Type {
	case EventClaim:
		switch s.State {
		case StatePending, StateReturned:
			for _, d := range st.DependsOn {
				if l.stages[d].State != StateSubmitted {
					return DetailDependency + d
				}
			}
			s.before = s.State
		case StateClaimed:
			// Takeover of a stale claim only: another actor, strictly after the TTL boundary.
			if held {
				return DetailState + StateClaimed
			}
			if !at.After(s.claimAt.Add(ttl)) {
				return DetailClaimNotStale
			}
		default:
			return DetailState + s.State
		}
		a := ev.Actor
		s.State, s.Holder, s.claimAt = StateClaimed, &a, at
		e.lifeFill(st, ev, pos)
	case EventHandoff:
		if !held {
			return notHeld
		}
		if ev.To.ID == ev.Actor.ID {
			return DetailHandoffToSelf
		}
		to := *ev.To
		s.Holder, s.claimAt = &to, at
	case EventRelease:
		if !held {
			return notHeld
		}
		s.State, s.Holder = s.before, nil
	case EventSubmit:
		if !held {
			return notHeld
		}
		e.lifeFill(st, ev, pos)
		e.lifeIndependence(ev, pos)
		x := ev
		s.State, s.Holder, s.LastSubmit = StateSubmitted, nil, &x
		s.submitters[ev.Actor.ID] = true
	case EventReturn:
		if !held {
			return notHeld
		}
		if ev.Target == ev.Stage || (!contains(e.closure[ev.Stage], ev.Target) && !contains(st.Reviews, ev.Target)) {
			return DetailTargetNotUpstream
		}
		if l.stages[ev.Target].State != StateSubmitted {
			return DetailTargetNotSubmit
		}
		e.returnAffected(ev)
	case EventReopen:
		if s.State != StateSubmitted || s.LastSubmit == nil {
			return DetailState + s.State
		}
		if s.LastSubmit.Actor.ID != ev.Actor.ID {
			return DetailNotLastSubmitter
		}
		e.returnAffected(ev)
	}
	for _, id := range e.affected(ev) {
		l.stages[id].LastSeq, l.stages[id].LastAt = ev.Seq, ev.At
	}
	return ""
}

// returnAffected sends every affected stage that has started back to returned, clearing holders; a pending
// stage stays pending. Only the target of a return counts it, and only when it was submitted: the stages
// after it and a voluntary reopen are rework, not returns (lifecycle.maxReturns).
func (e *evaluator) returnAffected(ev Event) {
	for _, id := range e.affected(ev) {
		x := e.life.stages[id]
		if x.State == StatePending {
			continue
		}
		if ev.Type == EventReturn && id == ev.Target && x.State == StateSubmitted {
			x.Returns++
		}
		x.State, x.Holder = StateReturned, nil
	}
}

func (e *evaluator) lifeFinding(pos int, f Finding) {
	e.life.findings = append(e.life.findings, f)
	e.life.byEvent[pos] = append(e.life.byEvent[pos], f)
}

// lifeFill is the persona rule on events: the actor kind of a claim or submit is in the persona's fills.
func (e *evaluator) lifeFill(st *Stage, ev Event, pos int) {
	if p := e.personas[st.Persona]; p == nil || !contains(p.Fills, ev.Actor.Kind) {
		e.lifeFinding(pos, Finding{Code: CodePerFillNotAllowed, Stage: st.ID, Ref: ev.Actor.Kind})
	}
}

// lifeIndependence is independence on events: whoever submits a stage differs from every submitter of a
// stage it reviews, and from every submitter of a stage that reviews it (the whole log is one cycle).
func (e *evaluator) lifeIndependence(ev Event, pos int) {
	st := e.stage[ev.Stage]
	for _, x := range st.Reviews {
		if e.life.stages[x].submitters[ev.Actor.ID] {
			e.lifeFinding(pos, Finding{Code: CodeSodReviewerIsAuthor, Stage: st.ID, Ref: x})
		}
	}
	for _, id := range e.order {
		if y := e.stage[id]; contains(y.Reviews, ev.Stage) && e.life.stages[id].submitters[ev.Actor.ID] {
			e.lifeFinding(pos, Finding{Code: CodeSodReviewerIsAuthor, Stage: id, Ref: ev.Stage})
		}
	}
}

// lifecycle is §5 step 6a: replay the event log, then require every stage evaluated in the phase to be
// submitted, with a change entry that matches its latest submit.
func (e *evaluator) lifecycle() {
	e.replay()
	if !e.life.valid() {
		e.add(e.life.invalidFinding())
		return
	}
	for _, f := range e.life.findings {
		if e.inPhase(f.Stage) {
			e.addStage(f)
		}
	}
	for _, id := range e.order {
		if !e.inPhase(id) {
			continue
		}
		s := e.life.stages[id]
		if s.State != StateSubmitted {
			e.addStage(Finding{Code: CodeLifStageNotSubmitted, Stage: id})
			continue
		}
		ent := e.entry[id]
		if ent != nil && (ent.Producer.ID != s.LastSubmit.Actor.ID || ent.Producer.Kind != s.LastSubmit.Actor.Kind ||
			ent.Deliverable.SHA256 != s.LastSubmit.DeliverableSHA256) {
			e.addStage(Finding{Code: CodeLifSubmitMismatch, Stage: id})
		}
	}
}

// returnsOf is the return count of a stage; 0 when the log is invalid.
func (e *evaluator) returnsOf(id string) int {
	if !e.life.valid() {
		return 0
	}
	return e.life.stages[id].Returns
}

// returnLimit reports a stage returned more than lifecycle.maxReturns times: its gate is human at every tier.
func (e *evaluator) returnLimit(id string) bool {
	return e.returnsOf(id) > e.p.Lifecycle.EffectiveMaxReturns()
}

// orderAnalysis is the proof of order of §2.7 (merge phase). For every code-producing stage (subject tree,
// no reviews) and every deliverable stage D in its transitive dependsOn, the first commit that changes a
// path that is not a change-record path must come strictly after the first commit adding or modifying D's
// deliverable file. A human gate also needs its required number of distinct eligible signers
// whose signed approval files were last written before that commit.
// Stages that are no such D are not-applicable; so is every stage in design phase.
func (e *evaluator) orderAnalysis() map[string]string {
	out := map[string]string{}
	for _, id := range e.order {
		out[id] = OrderNotApplicable
	}
	if e.in.Phase != PhaseMerge || e.in.Subject == nil {
		return out
	}
	commits := e.in.Subject.Commits
	firstCode := -1
	for i := 0; i < len(commits) && firstCode < 0; i++ {
		for _, cp := range commits[i].ChangedPaths {
			if !e.changeRecord(cp.Path) {
				firstCode = i
				break
			}
		}
	}
	for _, cid := range e.order {
		cs := e.stage[cid]
		if cs.Subject != SubjectTree || len(cs.Reviews) > 0 {
			continue
		}
		for _, d := range e.closure[cid] {
			if d == cid || e.stage[d].Subject != SubjectDeliverable || out[d] == OrderViolated {
				continue
			}
			out[d] = e.orderOf(d, firstCode, commits)
		}
	}
	return out
}

func (e *evaluator) orderOf(d string, firstCode int, commits []Commit) string {
	if firstCode < 0 {
		return OrderOK // no code commit: nothing came before the design
	}
	ent := e.entry[d]
	if ent == nil {
		return OrderViolated
	}
	dir := ChangeDirOf(e.c.ChangeID) + "/"
	first, _ := commitSpan(commits, dir+ent.Deliverable.Path)
	if first < 0 || first >= firstCode {
		return OrderViolated
	}
	if e.modes[d] != ModeHuman {
		return OrderOK
	}
	gate := e.stage[d].Gate
	early := map[string]bool{}
	for _, a := range e.eligibleBy[gate.ID] {
		if a.Source != "signed" || !strings.HasPrefix(a.Ref, "approvals/") {
			continue
		}
		if _, last := commitSpan(commits, dir+a.Ref); last >= 0 && last < firstCode {
			early[a.ApproverID] = true
		}
	}
	if len(early) >= max(1, gate.MinApprovals.At(e.tier)) {
		return OrderOK
	}
	return OrderViolated
}

// commitSpan returns the indexes of the first and the last commit that add or modify path (-1 when none).
func commitSpan(commits []Commit, path string) (int, int) {
	first, last := -1, -1
	for i, c := range commits {
		for _, cp := range c.ChangedPaths {
			if cp.Path == path && cp.Status != "D" {
				if first < 0 {
					first = i
				}
				last = i
			}
		}
	}
	return first, last
}

// StatusActor is an actor in a status report.
type StatusActor struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Tool string `json:"tool,omitempty"`
}

// NextEvent is one event that would be legal next on a stage. By is "holder", "last-submitter", "any"
// (an actor whose kind is in Kinds) or "other-than-holder" (a takeover of a stale claim).
type NextEvent struct {
	Type    string   `json:"type"`
	By      string   `json:"by"`
	ActorID string   `json:"actorId,omitempty"`
	Kinds   []string `json:"kinds,omitempty"`
	Targets []string `json:"targets,omitempty"`
}

// StageStatus is the lifecycle view of one stage (`gate status`, §8).
type StageStatus struct {
	Stage  string       `json:"stage"`
	GateID string       `json:"gateId"`
	State  string       `json:"state"`
	Holder *StatusActor `json:"holder"`
	Stale  bool         `json:"stale"`
	// TakeoverAfter is, for a claimed stage, the claim time plus claimTtlHours: another actor may take
	// the claim over with a claim strictly later than it (§2.7). Omitted otherwise.
	TakeoverAfter string      `json:"takeoverAfter,omitempty"`
	Returns       int         `json:"returns"`
	ReturnLimit   bool        `json:"returnLimit"`
	LastSeq       int64       `json:"lastSeq"`
	LastAt        string      `json:"lastAt"`
	Gate          string      `json:"gate"`
	Order         string      `json:"order"`
	Next          []NextEvent `json:"next"`
}

// GateNeed is a human gate that lacks approvals.
type GateNeed struct {
	GateID    string `json:"gateId"`
	Stage     string `json:"stage,omitempty"`
	Approvals int    `json:"approvals"`
	Required  int    `json:"required"`
}

// Resume tells a new session where the change stands: stages actionable now (held or claimable), open
// blocking questions and gates lacking approvals.
type Resume struct {
	Actionable       []string   `json:"actionable"`
	OpenQuestions    []string   `json:"openQuestions"`
	MissingApprovals []GateNeed `json:"missingApprovals"`
}

// Status is the lifecycle status of an input. Findings holds the input, floor and layer findings that
// stopped evaluation, or else the lifecycle log findings (LIF-EVENT-INVALID, LIF-SUBMIT-MISMATCH); Stages
// is empty when either exists for the log. Result is the verdict of the same input.
type Status struct {
	Stages   []StageStatus
	Resume   Resume
	Findings []Finding
	Result   Result
}

func statusActor(a *Actor) *StatusActor {
	if a == nil {
		return nil
	}
	return &StatusActor{Kind: a.Kind, ID: a.ID, Tool: a.Tool}
}

// StatusOf evaluates the input and returns the lifecycle status (`gate status`) with the verdict.
func StatusOf(in Input) Status {
	e, r := evaluate(in)
	st := Status{Result: r, Stages: []StageStatus{}, Findings: []Finding{},
		Resume: Resume{Actionable: []string{}, OpenQuestions: []string{}, MissingApprovals: []GateNeed{}}}
	if e == nil {
		st.Findings = r.Findings
		return st
	}
	for _, f := range r.Findings {
		if f.Code == CodeLifEventInvalid || f.Code == CodeLifSubmitMismatch {
			st.Findings = append(st.Findings, f)
		}
	}
	for _, d := range e.c.Decisions {
		if d.Kind == "blocking-question" && d.Status == "open" {
			st.Resume.OpenQuestions = append(st.Resume.OpenQuestions, d.ID)
		}
	}
	gates := map[string]GateResult{}
	for _, g := range r.Gates {
		gates[g.GateID] = g
		if g.Mode == ModeHuman && g.Approvals < g.Required {
			st.Resume.MissingApprovals = append(st.Resume.MissingApprovals, GateNeed{GateID: g.GateID, Stage: g.Stage, Approvals: g.Approvals, Required: g.Required})
		}
	}
	if !e.life.valid() {
		return st
	}
	ttl := time.Duration(e.p.Lifecycle.EffectiveClaimTTLHours()) * time.Hour
	for _, id := range e.order {
		s := e.life.stages[id]
		g := gates[e.stage[id].Gate.ID]
		ss := StageStatus{Stage: id, GateID: g.GateID, State: s.State, Holder: statusActor(s.Holder), Returns: s.Returns,
			ReturnLimit: e.returnLimit(id), LastSeq: s.LastSeq, LastAt: s.LastAt, Gate: g.Status, Order: e.orders[id], Next: []NextEvent{}}
		ss.Stale = s.State == StateClaimed && e.in.Now.Sub(s.claimAt) > ttl
		if s.State == StateClaimed {
			ss.TakeoverAfter = s.claimAt.Add(ttl).UTC().Format(time.RFC3339)
		}
		ss.Next = e.nextEvents(id, ss.Stale)
		if s.State == StateClaimed || (len(ss.Next) > 0 && ss.Next[0].Type == EventClaim) {
			st.Resume.Actionable = append(st.Resume.Actionable, id)
		}
		st.Stages = append(st.Stages, ss)
	}
	return st
}

// nextEvents lists the events that would be legal next on a stage and who may issue them.
func (e *evaluator) nextEvents(id string, stale bool) []NextEvent {
	s := e.life.stages[id]
	st := e.stage[id]
	var kinds []string
	if p := e.personas[st.Persona]; p != nil {
		kinds = append(kinds, p.Fills...)
	}
	out := []NextEvent{}
	switch s.State {
	case StatePending, StateReturned:
		for _, d := range st.DependsOn {
			if e.life.stages[d].State != StateSubmitted {
				return out
			}
		}
		out = append(out, NextEvent{Type: EventClaim, By: "any", Kinds: kinds})
	case StateClaimed:
		h := s.Holder.ID
		out = append(out, NextEvent{Type: EventHandoff, By: "holder", ActorID: h}, NextEvent{Type: EventRelease, By: "holder", ActorID: h},
			NextEvent{Type: EventSubmit, By: "holder", ActorID: h})
		var targets []string
		for _, t := range e.order {
			if t != id && (contains(e.closure[id], t) || contains(st.Reviews, t)) && e.life.stages[t].State == StateSubmitted {
				targets = append(targets, t)
			}
		}
		sort.Strings(targets)
		if len(targets) > 0 {
			out = append(out, NextEvent{Type: EventReturn, By: "holder", ActorID: h, Targets: targets})
		}
		if stale {
			out = append(out, NextEvent{Type: EventClaim, By: "other-than-holder", ActorID: h, Kinds: kinds})
		}
	case StateSubmitted:
		out = append(out, NextEvent{Type: EventReopen, By: "last-submitter", ActorID: s.LastSubmit.Actor.ID})
	}
	return out
}

// CheckNextEvent replays the input's log with ev appended and reports why ev would not be legal as the
// next event: the input, floor or layer findings that stop evaluation, LIF-EVENT-INVALID (at an earlier
// position when the log is already invalid), or the persona and independence findings ev itself causes.
// An empty result means ev is legal. ev.Seq and ev.Prev must already be set (NextLink).
func CheckNextEvent(in Input, ev Event) (fs []Finding) {
	defer func() {
		if r := recover(); r != nil {
			fs = []Finding{{Code: CodeInInternal}}
		}
	}()
	if in.Change == nil {
		return []Finding{{Code: CodeInChangeMissing}}
	}
	c := *in.Change
	c.Events = append(append([]Event(nil), in.Change.Events...), ev)
	in.Change = &c
	e, stop := prepare(in)
	if stop != nil {
		return stop
	}
	e.replay()
	if !e.life.valid() {
		return []Finding{e.life.invalidFinding()}
	}
	return normalize(e.life.byEvent[len(c.Events)])
}
