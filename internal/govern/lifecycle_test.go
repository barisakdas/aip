package govern

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

// step is one event of a test log. A zero sha on a submit means the stage's recorded digest; a zero at
// means the next generated time.
type step struct {
	typ, stage, actor string
	to, target        string
	reason, sha, at   string
}

func agent(id string) Actor { return Actor{Kind: KindAgent, ID: id} }

// logOf rebuilds c.Events from steps, chaining seq and prev.
func logOf(c *Change, steps ...step) {
	c.Events = nil
	for _, s := range steps {
		ev := Event{Type: s.typ, Stage: s.stage, Actor: agent(s.actor), Target: s.target, Reason: s.reason, At: s.at}
		if s.to != "" {
			to := agent(s.to)
			ev.To = &to
		}
		if s.typ == EventSubmit {
			ev.DeliverableSHA256 = s.sha
			if s.sha == "" {
				ev.DeliverableSHA256 = hexSum(s.stage + " v1")
			}
		}
		appendEvent(c, ev)
	}
}

// done claims and submits stages as their reference producers (agent-<stage>).
func done(stages ...string) []step {
	var out []step
	for _, s := range stages {
		out = append(out, step{typ: EventClaim, stage: s, actor: "agent-" + s}, step{typ: EventSubmit, stage: s, actor: "agent-" + s})
	}
	return out
}

func join(parts ...[]step) []step {
	var out []step
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// lifeOf evaluates refInput with the given log and returns the evaluator's replay.
func lifeOf(t *testing.T, in Input) *evaluator {
	t.Helper()
	e, stop := prepare(in)
	if stop != nil {
		t.Fatalf("prepare: %v", stop)
	}
	e.replay()
	return e
}

func TestEventLineCanonical(t *testing.T) {
	to := Actor{Kind: KindHuman, ID: "ayse"}
	ev := Event{Seq: 3, Type: EventHandoff, Stage: "develop", Actor: Actor{Kind: KindAgent, ID: "s-1", Tool: "codex"},
		At: "2026-12-09T10:00:00Z", To: &to, Reason: "going on leave", Prev: strings.Repeat("a", 64)}
	want := "AIP-G1-EVENT\n3\thandoff\tdevelop\tagent\ts-1\tcodex\t2026-12-09T10:00:00Z\thuman\tayse\t\t\tgoing on leave\t\t" + strings.Repeat("a", 64) + "\n"
	if got := EventLine(ev); got != want {
		t.Fatalf("line %q\nwant %q", got, want)
	}
	if EventDigest(ev) != hexSum(want) {
		t.Fatal("digest is not the SHA-256 of the line")
	}
	seq, prev := NextLink(nil)
	if seq != 1 || prev != strings.Repeat("0", 64) {
		t.Fatalf("first link %d %s", seq, prev)
	}
	if seq, prev = NextLink([]Event{ev, ev}); seq != 3 || prev != hexSum(want) {
		t.Fatalf("next link %d %s", seq, prev)
	}
}

// Every transition of §2.7, legal and illegal. bad is the 1-based position of the first invalid event,
// 0 when the whole log is legal.
func TestLifecycleTransitions(t *testing.T) {
	ab := done("analysis", "design")
	abd := done("analysis", "design", "develop")
	reason := "needs rework"
	cases := []struct {
		name  string
		steps []step
		bad   int
	}{
		{"claim pending", []step{{typ: EventClaim, stage: "analysis", actor: "x"}}, 0},
		{"claim with dependency not submitted (skipped claim)", []step{{typ: EventClaim, stage: "design", actor: "x"}}, 1},
		{"claim with dependency only claimed", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventClaim, stage: "design", actor: "y"}}, 2},
		{"claim twice by the holder", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventClaim, stage: "analysis", actor: "x"}}, 2},
		{"two holders", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventClaim, stage: "analysis", actor: "y"}}, 2},
		{"claim a submitted stage", join(done("analysis"), []step{{typ: EventClaim, stage: "analysis", actor: "y"}}), 3},
		{"one actor holds two stages", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventSubmit, stage: "analysis", actor: "x"},
			{typ: EventClaim, stage: "design", actor: "x"}}, 0},
		{"handoff", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventHandoff, stage: "analysis", actor: "x", to: "y", reason: reason},
			{typ: EventSubmit, stage: "analysis", actor: "y"}}, 0},
		{"handoff without reason", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventHandoff, stage: "analysis", actor: "x", to: "y"}}, 2},
		{"handoff by non-holder", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventHandoff, stage: "analysis", actor: "y", to: "z", reason: reason}}, 2},
		{"handoff to self", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventHandoff, stage: "analysis", actor: "x", to: "x", reason: reason}}, 2},
		{"handoff of a pending stage", []step{{typ: EventHandoff, stage: "analysis", actor: "x", to: "y", reason: reason}}, 1},
		{"old holder submits after handoff", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventHandoff, stage: "analysis", actor: "x", to: "y", reason: reason},
			{typ: EventSubmit, stage: "analysis", actor: "x"}}, 3},
		{"release then claim by another", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventRelease, stage: "analysis", actor: "x", reason: reason},
			{typ: EventClaim, stage: "analysis", actor: "y"}}, 0},
		{"release without reason", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventRelease, stage: "analysis", actor: "x"}}, 2},
		{"release by non-holder", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventRelease, stage: "analysis", actor: "y", reason: reason}}, 2},
		{"submit by non-holder", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventSubmit, stage: "analysis", actor: "y"}}, 2},
		{"submit unclaimed", []step{{typ: EventSubmit, stage: "analysis", actor: "x"}}, 1},
		{"submit twice", join(done("analysis"), []step{{typ: EventSubmit, stage: "analysis", actor: "agent-analysis"}}), 3},
		{"review returns develop", join(abd, []step{{typ: EventClaim, stage: "review", actor: "r"}, {typ: EventReturn, stage: "review", actor: "r", target: "develop", reason: reason}}), 0},
		{"return a dependency of a dependency", join(abd, []step{{typ: EventClaim, stage: "review", actor: "r"}, {typ: EventReturn, stage: "review", actor: "r", target: "design", reason: reason}}), 0},
		{"return without reason", join(abd, []step{{typ: EventClaim, stage: "review", actor: "r"}, {typ: EventReturn, stage: "review", actor: "r", target: "develop"}}), 8},
		{"return by non-holder", join(abd, []step{{typ: EventClaim, stage: "review", actor: "r"}, {typ: EventReturn, stage: "review", actor: "q", target: "develop", reason: reason}}), 8},
		{"return to a stage that is no dependency", join(abd, []step{{typ: EventClaim, stage: "review", actor: "r"}, {typ: EventReturn, stage: "review", actor: "r", target: "qa", reason: reason}}), 8},
		{"return to itself", join(abd, []step{{typ: EventClaim, stage: "review", actor: "r"}, {typ: EventReturn, stage: "review", actor: "r", target: "review", reason: reason}}), 8},
		{"return from an unclaimed stage", join(abd, []step{{typ: EventReturn, stage: "review", actor: "r", target: "develop", reason: reason}}), 7},
		{"reopen by the last submitter", join(ab, []step{{typ: EventReopen, stage: "design", actor: "agent-design", reason: reason}}), 0},
		{"reopen by another actor", join(ab, []step{{typ: EventReopen, stage: "design", actor: "z", reason: reason}}), 5},
		{"reopen without reason", join(ab, []step{{typ: EventReopen, stage: "design", actor: "agent-design"}}), 5},
		{"reopen a claimed stage", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventReopen, stage: "analysis", actor: "x", reason: reason}}, 2},
		{"unknown stage", []step{{typ: EventClaim, stage: "deploy", actor: "x"}}, 1},
		{"unknown type", []step{{typ: "approve", stage: "analysis", actor: "x"}}, 1},
		{"time goes back", []step{{typ: EventClaim, stage: "analysis", actor: "x", at: "2026-12-09T10:00:00Z"}, {typ: EventSubmit, stage: "analysis", actor: "x", at: "2026-12-09T09:59:59Z"}}, 2},
		{"event in the future", []step{{typ: EventClaim, stage: "analysis", actor: "x", at: "2026-12-09T12:35:01Z"}}, 1},
		{"event at the skew boundary", []step{{typ: EventClaim, stage: "analysis", actor: "x", at: "2026-12-09T12:35:00Z"}}, 0},
		{"time with an offset", []step{{typ: EventClaim, stage: "analysis", actor: "x", at: "2026-12-09T10:00:00+01:00"}}, 1},
		{"target on a claim", []step{{typ: EventClaim, stage: "analysis", actor: "x", target: "design"}}, 1},
		{"submit with a bad digest", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventSubmit, stage: "analysis", actor: "x", sha: "ABC"}}, 2},
		{"reason with a control character", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventRelease, stage: "analysis", actor: "x", reason: "a\tb"}}, 2},
		{"reason too long", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventRelease, stage: "analysis", actor: "x", reason: strings.Repeat("é", 501)}}, 2},
		{"handoff without to", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventHandoff, stage: "analysis", actor: "x", reason: reason}}, 2},
		{"handoff to an invalid actor", []step{{typ: EventClaim, stage: "analysis", actor: "x"}, {typ: EventHandoff, stage: "analysis", actor: "x", to: "Bad Id", reason: reason}}, 2},
		{"return without target", join(abd, []step{{typ: EventClaim, stage: "review", actor: "r"}, {typ: EventReturn, stage: "review", actor: "r", reason: reason}}), 8},
		{"return to an unknown stage", join(abd, []step{{typ: EventClaim, stage: "review", actor: "r"}, {typ: EventReturn, stage: "review", actor: "r", target: "deploy", reason: reason}}), 8},
		{"release of a returned stage", join(abd, []step{{typ: EventClaim, stage: "review", actor: "r"}, {typ: EventReturn, stage: "review", actor: "r", target: "develop", reason: reason},
			{typ: EventRelease, stage: "develop", actor: "agent-develop", reason: reason}}), 9},
	}
	// The detail of the first invalid event (LIF-EVENT-INVALID detail, §2.7), per case with bad > 0.
	details := map[string]string{
		"claim with dependency not submitted (skipped claim)": "dependency:analysis",
		"claim with dependency only claimed":                  "dependency:analysis",
		"claim twice by the holder":                           "state:claimed",
		"two holders":                                         "claim-not-stale",
		"claim a submitted stage":                             "state:submitted",
		"handoff without reason":                              "reason-required",
		"handoff by non-holder":                               "not-holder",
		"handoff to self":                                     "handoff-to-self",
		"handoff of a pending stage":                          "state:pending",
		"old holder submits after handoff":                    "not-holder",
		"release without reason":                              "reason-required",
		"release by non-holder":                               "not-holder",
		"submit by non-holder":                                "not-holder",
		"submit unclaimed":                                    "state:pending",
		"submit twice":                                        "state:submitted",
		"return without reason":                               "reason-required",
		"return by non-holder":                                "not-holder",
		"return to a stage that is no dependency":             "target-not-upstream",
		"return to itself":                                    "target-not-upstream",
		"return from an unclaimed stage":                      "state:pending",
		"reopen by another actor":                             "not-last-submitter",
		"reopen without reason":                               "reason-required",
		"reopen a claimed stage":                              "state:claimed",
		"unknown stage":                                       "stage-unknown",
		"unknown type":                                        "type",
		"time goes back":                                      "time-order",
		"event in the future":                                 "time-future",
		"time with an offset":                                 "time-format",
		"target on a claim":                                   "field-forbidden:target",
		"submit with a bad digest":                            "digest-format",
		"reason with a control character":                     "reason-invalid",
		"reason too long":                                     "reason-invalid",
		"handoff without to":                                  "field-required:to",
		"handoff to an invalid actor":                         "to",
		"return without target":                               "field-required:target",
		"return to an unknown stage":                          "target-unknown",
		"release of a returned stage":                         "state:returned",
	}
	for _, c := range cases {
		in := refInput(TierMedium, "x")
		logOf(in.Change, c.steps...)
		e := lifeOf(t, in)
		if e.life.invalid != c.bad {
			t.Errorf("%s: invalid at %d, want %d", c.name, e.life.invalid, c.bad)
		}
		if want := details[c.name]; e.life.detail != want || (c.bad > 0) != (want != "") {
			t.Errorf("%s: detail %q, want %q", c.name, e.life.detail, want)
		}
		if c.bad > 0 {
			want := Finding{Code: CodeLifEventInvalid, Ref: strconv.Itoa(c.bad), Detail: details[c.name]}
			if r := Evaluate(in); !hasFinding(r, want) {
				t.Errorf("%s: %v, want %v", c.name, r.Findings, want)
			}
		}
	}
}

// The details no transition of the reference policy reaches: a return to a reviewed stage that is not
// submitted (reviews may name a stage outside dependsOn), and a log beyond MaxEvents (the input bound
// refuses it first; the replay still names it).
func TestLifecycleDetailsBeyondReference(t *testing.T) {
	in := refInput(TierMedium, "x")
	in.Policy.Stages[0].Reviews = []string{"design"}
	logOf(in.Change, step{typ: EventClaim, stage: "analysis", actor: "x"},
		step{typ: EventReturn, stage: "analysis", actor: "x", target: "design", reason: "design not started"})
	if e := lifeOf(t, in); e.life.invalid != 2 || e.life.detail != DetailTargetNotSubmit {
		t.Fatalf("return to a pending reviewed stage: %d %q", e.life.invalid, e.life.detail)
	}
	in = refInput(TierMedium, "x")
	e := lifeOf(t, in)
	e.c.Events = make([]Event, MaxEvents+1)
	e.replay()
	if f := e.life.invalidFinding(); f != (Finding{Code: CodeLifEventInvalid, Ref: strconv.Itoa(MaxEvents + 1), Detail: DetailLogTooLong}) {
		t.Fatalf("log too long: %+v", f)
	}
}

func TestLifecycleFieldsAndChain(t *testing.T) {
	base := func() Input {
		in := refInput(TierMedium, "x")
		logOf(in.Change, done("analysis", "design")...)
		return in
	}
	cases := []struct {
		name   string
		mut    func(c *Change)
		bad    int
		detail string
	}{
		{"seq gap", func(c *Change) { c.Events[2].Seq = 4 }, 3, "seq"},
		{"seq repeat", func(c *Change) { c.Events[1].Seq = 1 }, 2, "seq"},
		{"broken prev", func(c *Change) { c.Events[3].Prev = strings.Repeat("f", 64) }, 4, "prev"},
		{"earlier event edited", func(c *Change) { c.Events[0].Actor.Tool = "codex" }, 2, "prev"},
		{"event removed", func(c *Change) { c.Events = append(c.Events[:1], c.Events[2:]...) }, 2, "seq"},
		{"to on a claim", func(c *Change) { a := agent("y"); c.Events[0].To = &a; rechain(c) }, 1, "field-forbidden:to"},
		{"digest on a claim", func(c *Change) { c.Events[0].DeliverableSHA256 = hexSum("x"); rechain(c) }, 1, "field-forbidden:deliverableSha256"},
		{"submit without digest", func(c *Change) { c.Events[1].DeliverableSHA256 = ""; rechain(c) }, 2, "field-required:deliverableSha256"},
		{"actor kind", func(c *Change) { c.Events[0].Actor.Kind = "robot"; rechain(c) }, 1, "actor"},
		{"actor id", func(c *Change) { c.Events[0].Actor.ID = "Bad Id"; rechain(c) }, 1, "actor"},
	}
	for _, c := range cases {
		in := base()
		c.mut(in.Change)
		e := lifeOf(t, in)
		if e.life.invalid != c.bad {
			t.Errorf("%s: invalid at %d, want %d", c.name, e.life.invalid, c.bad)
		}
		r := Evaluate(in)
		if !hasFinding(r, Finding{Code: CodeLifEventInvalid, Ref: strconv.Itoa(c.bad), Detail: c.detail}) {
			t.Errorf("%s: %v, want detail %q", c.name, r.Findings, c.detail)
		}
	}
}

// rechain recomputes seq and prev after a field edit, so that only the edited field is wrong.
func rechain(c *Change) {
	evs := c.Events
	c.Events = nil
	for _, ev := range evs {
		ev.Seq, ev.Prev = NextLink(c.Events)
		c.Events = append(c.Events, ev)
	}
}

func TestLifecycleStates(t *testing.T) {
	in := refInput(TierMedium, "x")
	logOf(in.Change, join(done("analysis", "design", "develop"), []step{{typ: EventClaim, stage: "review", actor: "r"},
		{typ: EventReturn, stage: "review", actor: "r", target: "develop", reason: "missing tests"}})...)
	e := lifeOf(t, in)
	want := map[string]string{"analysis": StateSubmitted, "design": StateSubmitted, "develop": StateReturned, "review": StateReturned,
		"qa": StatePending, "security": StatePending}
	for s, st := range want {
		if got := e.life.stages[s]; got.State != st || got.Holder != nil {
			t.Errorf("%s: %+v, want %s", s, got, st)
		}
	}
	if e.life.stages["develop"].Returns != 1 || e.life.stages["review"].Returns != 0 {
		t.Fatalf("returns: develop %d review %d", e.life.stages["develop"].Returns, e.life.stages["review"].Returns)
	}
	// A release goes back to the state before the claim.
	logOf(in.Change, join(done("analysis"), []step{{typ: EventReopen, stage: "analysis", actor: "agent-analysis", reason: "typo"},
		{typ: EventClaim, stage: "analysis", actor: "y"}, {typ: EventRelease, stage: "analysis", actor: "y", reason: "not mine"}})...)
	if s := lifeOf(t, in).life.stages["analysis"]; s.State != StateReturned || s.Returns != 0 {
		t.Fatalf("release after reopen: %+v", s)
	}
}

// §10: a merge with a returned stage, or with one never submitted, is blocked.
func TestLifecycleMergeNeedsEverySubmitted(t *testing.T) {
	in := approvedInput(t, TierMedium)
	in.Change.Events = in.Change.Events[:len(in.Change.Events)-1] // security claimed, not submitted
	r := Evaluate(in)
	requireCodes(t, r, CodeLifStageNotSubmitted)
	if !hasFinding(r, Finding{Code: CodeLifStageNotSubmitted, Stage: "security"}) || len(r.Findings) != 1+countCode(r, CodeGateApprovalsMissing) {
		t.Fatalf("%s", mustJSON(t, r))
	}

	in = approvedInput(t, TierMedium)
	appendEvent(in.Change, Event{Type: EventReopen, Stage: "review", Actor: agent("agent-review"), Reason: "second look"})
	appendEvent(in.Change, Event{Type: EventClaim, Stage: "review", Actor: agent("r2")})
	appendEvent(in.Change, Event{Type: EventReturn, Stage: "review", Actor: agent("r2"), Target: "develop", Reason: "missing tests"})
	r = Evaluate(in)
	for _, s := range []string{"develop", "review", "qa", "security"} {
		if !hasFinding(r, Finding{Code: CodeLifStageNotSubmitted, Stage: s}) {
			t.Fatalf("%s not blocked: %s", s, mustJSON(t, r))
		}
	}
	// Design phase requires only the stages it evaluates.
	in = refInput(TierMedium, "x")
	in.Phase, in.Subject, in.Checks = PhaseDesign, nil, nil
	logOf(in.Change, done("analysis", "design")...)
	approve(t, &in, map[string][]string{"g-design": {"ayse"}})
	requirePass(t, Evaluate(in))
}

func countCode(r Result, code string) int {
	n := 0
	for _, f := range r.Findings {
		if f.Code == code {
			n++
		}
	}
	return n
}

// §10: a stage entry that does not match its latest submit (producer or digest).
func TestLifecycleSubmitMismatch(t *testing.T) {
	in := approvedInput(t, TierMedium)
	in.Change.Stages[2].Producer.ID = "someone-else"
	requireCodes(t, Evaluate(in), CodeLifSubmitMismatch)

	in = refInput(TierMedium, "x")
	logOf(in.Change, join(done("analysis", "design"), []step{{typ: EventClaim, stage: "develop", actor: "agent-develop"},
		{typ: EventSubmit, stage: "develop", actor: "agent-develop", sha: hexSum("older draft")}}, done("review", "qa", "security"))...)
	r := Evaluate(in)
	if !hasFinding(r, Finding{Code: CodeLifSubmitMismatch, Stage: "develop"}) || !hasFinding(r, Finding{Code: CodeStgDependencyBlocked, Stage: "review", Ref: "develop"}) {
		t.Fatalf("%s", mustJSON(t, r))
	}
}

// §10: review returns develop; the approvals given before the return do not count after the rework, even
// when the reworked deliverable has the same bytes; an approval of a stage the return did not reach stays.
func TestReturnMakesApprovalsStale(t *testing.T) {
	in := approvedInput(t, TierMedium)
	requirePass(t, Evaluate(in))
	appendEvent(in.Change, Event{Type: EventReopen, Stage: "review", Actor: agent("agent-review"), Reason: "second look"})
	appendEvent(in.Change, Event{Type: EventClaim, Stage: "review", Actor: agent("agent-review")})
	appendEvent(in.Change, Event{Type: EventReturn, Stage: "review", Actor: agent("agent-review"), Target: "develop", Reason: "missing tests"})
	for _, s := range []string{"develop", "review", "qa", "security"} {
		submitStages(in.Change, s)
	}
	r := Evaluate(in)
	requireCodes(t, r, CodeGateApprovalsMissing)
	for _, g := range []string{"g-review", "g-security"} {
		if !hasNotice(r, CodeAuthStaleSubject, g) || gateOf(r, g).Status != StatusBlocked {
			t.Fatalf("%s approval survived the return: %s", g, mustJSON(t, r))
		}
	}
	if gateOf(r, "g-design").Status != StatusPassed || gateOf(r, "g-develop").Returns != 1 {
		t.Fatalf("design approval or return count: %s", mustJSON(t, r))
	}
	// Re-approving the reworked subjects passes again.
	in.Approvals = nil
	approve(t, &in, approvalPlan[TierMedium])
	requirePass(t, Evaluate(in))
}

// §10: the persona rule and independence apply to events, not only to the change entries.
func TestLifecyclePersonaAndIndependence(t *testing.T) {
	in := approvedInput(t, TierMedium)
	in.Policy.Personas[2].Fills = []string{KindHuman} // developer
	in.Change.Stages[2].Producer = Actor{Kind: KindHuman, ID: "dev-h"}
	logOf(in.Change, join(done("analysis", "design"), []step{{typ: EventClaim, stage: "develop", actor: "a-1"},
		{typ: EventHandoff, stage: "develop", actor: "a-1", to: "dev-h", reason: "human takes over"}})...)
	in.Change.Events[len(in.Change.Events)-1].To.Kind = KindHuman
	rechain(in.Change)
	appendEvent(in.Change, Event{Type: EventSubmit, Stage: "develop", Actor: Actor{Kind: KindHuman, ID: "dev-h"}, DeliverableSHA256: hexSum("develop v1")})
	submitStages(in.Change, "review", "qa", "security")
	r := Evaluate(in)
	if !hasFinding(r, Finding{Code: CodePerFillNotAllowed, Stage: "develop", Ref: KindAgent}) {
		t.Fatalf("agent claim of a human-only persona: %s", mustJSON(t, r))
	}

	// dev-1 submitted develop, reopened it, dev-2 resubmitted; dev-1 then reviews: the entries differ,
	// the events do not.
	in = refInput(TierMedium, "x")
	in.Change.Stages[2].Producer.ID = "dev-2"
	in.Change.Stages[3].Producer.ID = "dev-1"
	logOf(in.Change, join(done("analysis", "design"), []step{{typ: EventClaim, stage: "develop", actor: "dev-1"}, {typ: EventSubmit, stage: "develop", actor: "dev-1"},
		{typ: EventReopen, stage: "develop", actor: "dev-1", reason: "handing over"}, {typ: EventClaim, stage: "develop", actor: "dev-2"},
		{typ: EventSubmit, stage: "develop", actor: "dev-2"}, {typ: EventClaim, stage: "review", actor: "dev-1"}, {typ: EventSubmit, stage: "review", actor: "dev-1"}},
		done("qa", "security"))...)
	r = Evaluate(in)
	if !hasFinding(r, Finding{Code: CodeSodReviewerIsAuthor, Stage: "review", Ref: "develop"}) {
		t.Fatalf("independence on events: %s", mustJSON(t, r))
	}
}

// §10: a stage returned more than maxReturns times has a human gate at every tier.
func TestMaxReturnsForcesHumanGate(t *testing.T) {
	in := approvedInput(t, TierMedium)
	in.Policy.Lifecycle.MaxReturns = 1
	for i := 0; i < 2; i++ {
		appendEvent(in.Change, Event{Type: EventReopen, Stage: "review", Actor: agent("agent-review"), Reason: "second look"})
		appendEvent(in.Change, Event{Type: EventClaim, Stage: "review", Actor: agent("agent-review")})
		appendEvent(in.Change, Event{Type: EventReturn, Stage: "review", Actor: agent("agent-review"), Target: "develop", Reason: "again"})
		submitStages(in.Change, "develop", "review", "qa", "security")
	}
	r := Evaluate(in)
	g := gateOf(r, "g-develop")
	if g.Mode != ModeHuman || g.Returns != 2 || g.Required != 1 || !hasFinding(r, Finding{Code: CodeGateApprovalsMissing, GateID: "g-develop", Stage: "develop"}) {
		t.Fatalf("g-develop %+v: %s", g, mustJSON(t, r))
	}
	in.Policy.Lifecycle.MaxReturns = 2
	if g := gateOf(Evaluate(in), "g-develop"); g.Mode != ModeAuto {
		t.Fatalf("at the limit the gate stays auto: %+v", g)
	}
	in.Policy.Lifecycle.MaxReturns = 21
	requireCodes(t, Evaluate(in), CodeFloorValue)
}

// §10: a stale claim may be taken over after the TTL, not before.
func TestStaleClaimTakeover(t *testing.T) {
	in := refInput(TierMedium, "x")
	in.Now = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	claim := step{typ: EventClaim, stage: "analysis", actor: "x", at: "2026-12-09T10:00:00Z"}
	for _, c := range []struct {
		at  string
		bad int
	}{{"2026-12-12T10:00:01Z", 0}, {"2026-12-12T10:00:00Z", 2}, {"2026-12-10T10:00:00Z", 2}} {
		logOf(in.Change, claim, step{typ: EventClaim, stage: "analysis", actor: "y", at: c.at})
		if got := lifeOf(t, in).life.invalid; got != c.bad {
			t.Errorf("takeover at %s: invalid %d, want %d", c.at, got, c.bad)
		}
	}
	// A handoff renews the claim time.
	logOf(in.Change, claim, step{typ: EventHandoff, stage: "analysis", actor: "x", to: "z", reason: "leave", at: "2026-12-11T10:00:00Z"},
		step{typ: EventClaim, stage: "analysis", actor: "y", at: "2026-12-12T10:00:01Z"})
	if got := lifeOf(t, in).life.invalid; got != 3 {
		t.Fatalf("takeover after a fresh handoff: invalid %d", got)
	}
	// Status reports a stale claim and the takeover; a merge with it blocks.
	logOf(in.Change, claim)
	st := StatusOf(in)
	s := st.Stages[0]
	if s.Stage != "analysis" || !s.Stale || s.State != StateClaimed || s.Holder.ID != "x" || s.Next[len(s.Next)-1].By != "other-than-holder" {
		t.Fatalf("status %+v", s)
	}
	requireCodes(t, st.Result, CodeLifStageNotSubmitted)
	in.Policy.Lifecycle.ClaimTTLHours = 200
	if StatusOf(in).Stages[0].Stale {
		t.Fatal("claim stale before its TTL")
	}
}

// strictOrder builds a merge input whose pull request has the given commits (a path list per commit).
func strictOrder(t *testing.T, commits ...[]string) Input {
	in := approvedInput(t, TierMedium)
	in.Policy.Lifecycle.Sequencing = SequencingStrict
	in.Subject.Commits = nil
	for i, paths := range commits {
		c := Commit{Commit: strings.Repeat(strconv.Itoa(5+i), 40)}
		for _, p := range paths {
			c.ChangedPaths = append(c.ChangedPaths, ChangedPath{Status: "A", Path: p})
		}
		in.Subject.Commits = append(in.Subject.Commits, c)
	}
	in.Subject.HeadCommit = in.Subject.Commits[len(in.Subject.Commits)-1].Commit
	return in
}

// §10: proof of order with sequencing strict, violated and satisfied; recorded only reports it.
func TestStrictOrder(t *testing.T) {
	dir := ".ai/changes/chg-0001/"
	record := []string{dir + "change.yaml", dir + "analysis.md", dir + "design.md"}
	approvals := []string{dir + "approvals/g-design-ayse.json"}
	code := []string{"src/orders/export.go"}
	rest := []string{dir + "develop.md", dir + "review.md", dir + "qa.md", dir + "security.md"}

	requirePass(t, Evaluate(strictOrder(t, record, approvals, append(code, rest...))))

	// The design approval was committed with the code: design violated, analysis (auto gate) fine.
	in := strictOrder(t, record, append(append(code, approvals...), rest...))
	r := Evaluate(in)
	if !hasFinding(r, Finding{Code: CodeLifOrderCodeBeforeDesign, Stage: "design"}) || hasFinding(r, Finding{Code: CodeLifOrderCodeBeforeDesign, Stage: "analysis"}) {
		t.Fatalf("approval with code: %s", mustJSON(t, r))
	}
	// Code before every document.
	in = strictOrder(t, code, record, approvals, rest)
	r = Evaluate(in)
	for _, s := range []string{"analysis", "design"} {
		if !hasFinding(r, Finding{Code: CodeLifOrderCodeBeforeDesign, Stage: s}) {
			t.Fatalf("%s: %s", s, mustJSON(t, r))
		}
	}
	// Recorded: computed and shown, never blocking.
	in.Policy.Lifecycle.Sequencing = SequencingRecorded
	requirePass(t, Evaluate(in))
	st := StatusOf(in)
	orders := map[string]string{}
	for _, s := range st.Stages {
		orders[s.Stage] = s.Order
	}
	if orders["analysis"] != OrderViolated || orders["design"] != OrderViolated || orders["develop"] != OrderNotApplicable || orders["review"] != OrderNotApplicable {
		t.Fatalf("orders %v", orders)
	}
	// An attested design approval counts at the gate but cannot prove commit order.
	in = strictOrder(t, record, append(code, rest...))
	for i := range in.Approvals {
		if in.Approvals[i].GateID == "g-design" {
			in.Approvals[i].Source, in.Approvals[i].Ref = "attested", "attestations/0"
		}
	}
	if !hasFinding(Evaluate(in), Finding{Code: CodeLifOrderCodeBeforeDesign, Stage: "design"}) {
		t.Fatal("attestation unexpectedly proved commit order")
	}
	// The last commit must be the head commit.
	in = strictOrder(t, record, code)
	in.Subject.HeadCommit = head40
	requireCodes(t, Evaluate(in), CodeInSubjectInvalid)
}

func TestStrictOrderRequiresEarlyQuorum(t *testing.T) {
	dir := ".ai/changes/chg-0001/"
	record := []string{dir + "change.yaml", dir + "analysis.md", dir + "design.md"}
	first := dir + "approvals/g-design-ayse.json"
	second := dir + "approvals/g-design-burak.json"
	code := []string{"src/orders/export.go"}
	makeInput := func(commits ...[]string) Input {
		in := strictOrder(t, commits...)
		for i := range in.Policy.Stages {
			if in.Policy.Stages[i].ID == "design" {
				in.Policy.Stages[i].Gate.MinApprovals = PerTierInt{Low: 0, Medium: 2, High: 2}
			}
		}
		approve(t, &in, map[string][]string{"g-design": {"burak"}})
		return in
	}
	requirePass(t, Evaluate(makeInput(record, []string{first, second}, code)))
	for name, in := range map[string]Input{
		"late":        makeInput(record, []string{first}, code, []string{second}),
		"same commit": makeInput(record, []string{first}, []string{code[0], second}),
	} {
		if !hasFinding(Evaluate(in), Finding{Code: CodeLifOrderCodeBeforeDesign, Stage: "design"}) {
			t.Errorf("%s: second signer unexpectedly proved commit order", name)
		}
	}
}

func TestStatusResume(t *testing.T) {
	in := refInput(TierMedium, "x")
	in.Change.Decisions = append(in.Change.Decisions, Decision{ID: "q1", Kind: "blocking-question", Stage: "develop", Text: "Which locale?", Status: "open"})
	logOf(in.Change, join(done("analysis", "design"), []step{{typ: EventClaim, stage: "develop", actor: "agent-develop"}})...)
	st := StatusOf(in)
	if len(st.Findings) != 0 || len(st.Stages) != 6 {
		t.Fatalf("status %+v", st)
	}
	if strings.Join(st.Resume.Actionable, ",") != "develop" || strings.Join(st.Resume.OpenQuestions, ",") != "q1" {
		t.Fatalf("resume %+v", st.Resume)
	}
	var gates []string
	for _, g := range st.Resume.MissingApprovals {
		gates = append(gates, g.GateID)
	}
	if strings.Join(gates, ",") != "g-design,g-develop,g-review,g-security,g-final" {
		t.Fatalf("missing approvals %v", gates)
	}
	dev := st.Stages[2]
	var types []string
	for _, n := range dev.Next {
		types = append(types, n.Type+":"+n.By+":"+strings.Join(n.Targets, "+"))
	}
	if dev.State != StateClaimed || strings.Join(types, ",") != "handoff:holder:,release:holder:,submit:holder:,return:holder:analysis+design" {
		t.Fatalf("develop next %v", types)
	}
	if n := st.Stages[0].Next; len(n) != 1 || n[0].Type != EventReopen || n[0].ActorID != "agent-analysis" {
		t.Fatalf("analysis next %+v", n)
	}
	if n := st.Stages[3].Next; len(n) != 0 {
		t.Fatalf("review is not claimable yet: %+v", n)
	}
	// An invalid log: the finding, no stage states.
	in.Change.Events[0].Seq = 9
	st = StatusOf(in)
	if len(st.Stages) != 0 || len(st.Findings) != 1 || st.Findings[0].Code != CodeLifEventInvalid {
		t.Fatalf("invalid log status %+v", st)
	}
	// Stopped input: the stop findings.
	in.PolicyDigest = "x"
	if st = StatusOf(in); len(st.Findings) == 0 || st.Findings[0].Code != CodeInPolicyDigest {
		t.Fatalf("stopped status %+v", st.Findings)
	}
}

func TestCheckNextEvent(t *testing.T) {
	in := refInput(TierMedium, "x")
	logOf(in.Change, done("analysis")...)
	next := func(ev Event) Event { ev.Seq, ev.Prev = NextLink(in.Change.Events); return ev }
	if fs := CheckNextEvent(in, next(Event{Type: EventClaim, Stage: "design", Actor: agent("arch"), At: eventAt(5)})); len(fs) != 0 {
		t.Fatalf("legal claim refused: %v", fs)
	}
	if fs := CheckNextEvent(in, next(Event{Type: EventClaim, Stage: "develop", Actor: agent("dev"), At: eventAt(5)})); len(fs) != 1 || fs[0].Ref != "3" {
		t.Fatalf("skipped claim: %v", fs)
	}
	in.Policy.Personas[1].Fills = []string{KindHuman}
	if fs := CheckNextEvent(in, next(Event{Type: EventClaim, Stage: "design", Actor: agent("arch"), At: eventAt(5)})); len(fs) != 1 || fs[0].Code != CodePerFillNotAllowed {
		t.Fatalf("persona: %v", fs)
	}
	in.Change.Events[0].Reason = "edited"
	if fs := CheckNextEvent(in, next(Event{Type: EventClaim, Stage: "design", Actor: agent("arch"), At: eventAt(5)})); len(fs) != 1 || fs[0].Ref != "2" {
		t.Fatalf("invalid log: %v", fs)
	}
	if fs := CheckNextEvent(Input{}, Event{}); len(fs) == 0 {
		t.Fatal("empty input accepted")
	}
}

// Layers: a child may not relax the parent's lifecycle settings.
func TestLifecycleLayers(t *testing.T) {
	parent, child := refPolicy(), refPolicy()
	parent.Lifecycle = Lifecycle{MaxReturns: 2, ClaimTTLHours: 24, Sequencing: SequencingStrict}
	child.Lifecycle = Lifecycle{MaxReturns: 3, ClaimTTLHours: 48}
	var refs []string
	for _, f := range CheckLayers(parent, child) {
		refs = append(refs, f.Ref)
	}
	if strings.Join(refs, ",") != "lifecycle.claimTtlHours,lifecycle.maxReturns,lifecycle.sequencing" {
		t.Fatalf("refs %v", refs)
	}
	child.Lifecycle = Lifecycle{MaxReturns: 1, ClaimTTLHours: 24, Sequencing: SequencingStrict}
	if fs := CheckLayers(parent, child); len(fs) != 0 {
		t.Fatalf("stricter child refused: %v", fs)
	}
}

// FuzzLifecycle builds event logs from fuzzer bytes (valid chains, arbitrary transitions) and asserts no
// panic, determinism and that an invalid log always blocks.
func FuzzLifecycle(f *testing.F) {
	f.Add([]byte{0, 0, 0, 3, 0, 0, 0, 1, 1, 3, 1, 1})
	f.Add([]byte{0, 2, 4, 5, 3, 3, 1, 9, 2, 255, 7, 64})
	f.Add([]byte{0, 0, 0, 3, 0, 0, 4, 0, 2, 1, 2, 2})
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 3*80 {
			ops = ops[:3*80]
		}
		types := []string{EventClaim, EventHandoff, EventRelease, EventSubmit, EventReturn, EventReopen, "bogus"}
		actors := []string{"a", "b", "c", "agent-develop"}
		in := refInput(TierMedium, "fuzz")
		in.Change.Events = nil
		for i := 0; i+2 < len(ops); i += 3 {
			typ := types[int(ops[i])%len(types)]
			stage := stageOrder[int(ops[i+1])%len(stageOrder)]
			actor := actors[int(ops[i+2])%len(actors)]
			ev := Event{Type: typ, Stage: stage, Actor: agent(actor), At: eventAt(i % 200)}
			switch typ {
			case EventHandoff:
				to := agent(actors[(int(ops[i+2])+1)%len(actors)])
				ev.To, ev.Reason = &to, "handoff"
			case EventRelease, EventReopen:
				ev.Reason = "rework"
			case EventReturn:
				ev.Target, ev.Reason = stageOrder[int(ops[i+2])%len(stageOrder)], "rework"
			case EventSubmit:
				ev.DeliverableSHA256 = hexSum(stage + " v1")
			}
			if ops[i]&0x80 != 0 {
				ev.Prev = strings.Repeat("e", 64) // a broken link
				ev.Seq = int64(len(in.Change.Events) + 1)
				in.Change.Events = append(in.Change.Events, ev)
				continue
			}
			appendEvent(in.Change, ev)
		}
		r := Evaluate(in)
		if hasCode(r, CodeInInternal) || (r.Result == ResultPass) != (len(r.Codes) == 0) {
			t.Fatalf("result %s codes %v", r.Result, r.Codes)
		}
		a, _ := json.Marshal(r)
		b, _ := json.Marshal(Evaluate(in))
		s1, _ := json.Marshal(StatusOf(in))
		s2, _ := json.Marshal(StatusOf(in))
		if string(a) != string(b) || string(s1) != string(s2) {
			t.Fatal("not deterministic")
		}
		if e, _ := prepare(in); e != nil {
			e.replay()
			if !e.life.valid() && r.Result == ResultPass {
				t.Fatal("an invalid log passed")
			}
		}
	})
}
