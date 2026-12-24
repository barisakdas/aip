package govern

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const (
	testPolicyPath = ".ai/standards/aip-governance.yaml"
	// testChangeFile is the change file of chg-0001; every merge-phase subject adds it (§5 step 4).
	testChangeFile = ".ai/changes/chg-0001/change.yaml"
)

var (
	testPolicyDigest = hexSum("policy bytes")
	base40           = strings.Repeat("a", 40)
	head40           = strings.Repeat("b", 40)
	tree40           = strings.Repeat("c", 40)
	content40        = strings.Repeat("e", 40)
)

var stageOrder = []string{"analysis", "design", "develop", "review", "qa", "security"}

// refPolicy is the reference policy: five personas, six stages, three tiers.
func refPolicy() *Policy {
	both := []string{KindHuman, KindAgent}
	return &Policy{
		SchemaVersion: "g1-policy-1", PolicyID: "acme-governance", Revision: 3,
		Personas: []Persona{
			{ID: "tech-lead", Fills: both, Sources: []string{"jira"}, EscalatesTo: KindHuman},
			{ID: "architect", Fills: both, Sources: []string{"confluence-arch", "jira"}, EscalatesTo: "tech-lead"},
			{ID: "developer", Fills: both},
			{ID: "qa", Fills: both},
			{ID: "security", Fills: both},
		},
		Sources: []Source{
			{ID: "confluence-arch", System: "confluence", Transport: "mcp", Access: "read", AuthorityClass: "approved-standard", MandatoryFor: []string{"architect"}},
			{ID: "jira", System: "jira", Transport: "manual", Access: "read", AuthorityClass: "reference"},
		},
		Checks: []Check{{ID: "unit-tests"}, {ID: "lint"}, {ID: "sast"}},
		Stages: []Stage{
			{ID: "analysis", Persona: "tech-lead", Subject: SubjectDeliverable,
				Gate: Gate{ID: "g-analysis", Mode: PerTierMode{ModeAuto, ModeAuto, ModeHuman}, ApproverRoles: []string{"design-authority"}, MinApprovals: PerTierInt{0, 0, 1}}},
			{ID: "design", Persona: "architect", DependsOn: []string{"analysis"}, Subject: SubjectDeliverable,
				Gate: Gate{ID: "g-design", Mode: PerTierMode{ModeAuto, ModeHuman, ModeHuman}, ApproverRoles: []string{"design-authority"}, MinApprovals: PerTierInt{0, 1, 2}}},
			{ID: "develop", Persona: "developer", DependsOn: []string{"design"}, Subject: SubjectTree,
				RequiredChecks: PerTierList{Low: []string{"unit-tests"}, Medium: []string{"unit-tests", "lint"}, High: []string{"unit-tests", "lint", "sast"}},
				Gate:           Gate{ID: "g-develop", Mode: PerTierMode{ModeAuto, ModeAuto, ModeAuto}}},
			{ID: "review", Persona: "tech-lead", DependsOn: []string{"develop"}, Subject: SubjectTree, Reviews: []string{"develop"},
				Gate: Gate{ID: "g-review", Mode: PerTierMode{ModeHuman, ModeHuman, ModeHuman}, ApproverRoles: []string{"code-authority"}, MinApprovals: PerTierInt{1, 1, 2}}},
			{ID: "qa", Persona: "qa", DependsOn: []string{"review"}, Subject: SubjectTree, Reviews: []string{"develop"},
				Gate: Gate{ID: "g-qa", Mode: PerTierMode{ModeAuto, ModeAuto, ModeHuman}, ApproverRoles: []string{"code-authority"}, MinApprovals: PerTierInt{0, 0, 1}}},
			{ID: "security", Persona: "security", DependsOn: []string{"qa"}, Subject: SubjectTree, Reviews: []string{"develop"},
				Gate: Gate{ID: "g-security", Mode: PerTierMode{ModeAuto, ModeHuman, ModeHuman}, ApproverRoles: []string{"security-authority"}, MinApprovals: PerTierInt{0, 1, 1}}},
		},
		FinalGate: &FinalGate{ID: "g-final", ApproverRoles: []string{"change-authority"}, MinApprovals: PerTierInt{1, 1, 2}},
		Risk: RiskPolicy{
			Default: TierMedium,
			Rules: []RiskRule{
				{ID: "auth-code", Tier: TierHigh, Paths: []string{"src/auth/", "**/migrations/**"}},
				{ID: "docs", Tier: TierLow, Paths: []string{"docs/"}},
			},
			OverrideRoles: []string{"risk-authority"}, PolicyOwnerRoles: []string{"policy-owner"},
		},
		ProtectedPaths: []string{".ai/standards/", ".github/workflows/"},
		Approvers: []Approver{
			{ID: "ayse", Roles: []string{"design-authority", "change-authority", "policy-owner"}, PlatformIDs: []string{"github:ayse"}},
			{ID: "burak", Roles: []string{"design-authority", "change-authority", "code-authority"}, PlatformIDs: []string{"github:burak"}},
			{ID: "ceren", Roles: []string{"code-authority", "change-authority"}, PlatformIDs: []string{"github:ceren"}},
			{ID: "deniz", Roles: []string{"security-authority", "risk-authority"}, PlatformIDs: []string{"github:deniz"}},
		},
		Adapters: []Adapter{{Path: "AGENTS.md"}, {Path: "CLAUDE.md"}},
	}
}

var tierPaths = map[Tier]string{TierLow: "docs/guide.md", TierMedium: "src/orders/export.go", TierHigh: "src/auth/login.go"}

// refInput is a merge-phase input touching one path of the given tier, with every producer an agent of
// the given tool and every check passed. It carries no approvals.
func refInput(t Tier, tool string) Input {
	c := &Change{
		SchemaVersion: "g1-change-1", ChangeID: "chg-0001", Title: "Add order export",
		Requester: Actor{Kind: KindHuman, ID: "mehmet"},
		Policy:    PolicyRef{PolicyID: "acme-governance", Revision: 3, SHA256: testPolicyDigest},
		Decisions: []Decision{{ID: "d1", Kind: "decision", Stage: "design", Text: "Use CSV", Status: "accepted"}},
	}
	deliverables := map[string]FileState{}
	for _, s := range stageOrder {
		cs := ChangeStage{
			Stage:       s,
			Producer:    Actor{Kind: KindAgent, ID: "agent-" + s, Tool: tool},
			Deliverable: Deliverable{Path: s + ".md", SHA256: hexSum(s + " v1")},
			CreatedAt:   "2026-12-09T10:00:00Z",
		}
		if s == "design" {
			cs.Sources = []SourceCitation{{SourceID: "confluence-arch", Version: "v17", SHA256: hexSum("arch")}}
		}
		c.Stages = append(c.Stages, cs)
		deliverables[s] = FileState{Exists: true, SHA256: cs.Deliverable.SHA256}
	}
	submitStages(c, stageOrder...)
	paths := []ChangedPath{{Status: "M", Path: tierPaths[t]}, {Status: "A", Path: testChangeFile}}
	return Input{
		Now:   testNow,
		Phase: PhaseMerge, Policy: refPolicy(), PolicyPath: testPolicyPath, PolicyDigest: testPolicyDigest,
		Change: c,
		Subject: &Subject{SchemaVersion: "g1-subject-1", BaseCommit: base40, HeadCommit: head40, HeadTree: tree40, ContentTree: content40,
			ChangedPaths: paths, Actors: []string{"github:mehmet"}, Commits: []Commit{{Commit: head40, ChangedPaths: paths}}},
		Checks: &Checks{SchemaVersion: "g1-checks-1", HeadTree: tree40, Results: []CheckResult{
			{CheckID: "unit-tests", Outcome: "passed"}, {CheckID: "lint", Outcome: "passed"}, {CheckID: "sast", Outcome: "passed"}}},
		Deliverables: deliverables,
		Adapters: map[string]FileState{
			"AGENTS.md": {Exists: true, SHA256: testPolicyDigest},
			"CLAUDE.md": {Exists: false},
		},
	}
}

var testNow = time.Date(2026, 12, 9, 12, 30, 0, 0, time.UTC)

// newHead moves the head to a new commit appended to the pull request's commit list (no changed paths,
// as an approval-only commit; callers add paths when they need them).
func newHead(in *Input, commit string) {
	in.Subject.HeadCommit = commit
	in.Subject.Commits = append(append([]Commit(nil), in.Subject.Commits...), Commit{Commit: commit})
}

// eventAt is the time of the n-th generated event: 09:00 plus n minutes on the test day.
func eventAt(n int) string {
	return time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC).Add(time.Duration(n) * time.Minute).Format(time.RFC3339)
}

// appendEvent appends ev with the next seq and prev; a zero At becomes the next generated time.
func appendEvent(c *Change, ev Event) {
	ev.Seq, ev.Prev = NextLink(c.Events)
	if ev.At == "" {
		ev.At = eventAt(len(c.Events))
	}
	c.Events = append(c.Events, ev)
}

// submitStages claims and submits each listed stage as its recorded producer with its recorded digest.
func submitStages(c *Change, stages ...string) {
	for _, s := range stages {
		for _, cs := range c.Stages {
			if cs.Stage != s {
				continue
			}
			appendEvent(c, Event{Type: EventClaim, Stage: s, Actor: cs.Producer})
			appendEvent(c, Event{Type: EventSubmit, Stage: s, Actor: cs.Producer, DeliverableSHA256: cs.Deliverable.SHA256})
		}
	}
}

// approvalPlan lists, per tier, the approvers that satisfy every human gate of the reference policy.
var approvalPlan = map[Tier]map[string][]string{
	TierLow:    {"g-review": {"ceren"}, "g-final": {"ayse"}},
	TierMedium: {"g-design": {"ayse"}, "g-review": {"ceren"}, "g-security": {"deniz"}, "g-final": {"ayse"}},
	TierHigh: {"g-analysis": {"ayse"}, "g-design": {"ayse", "burak"}, "g-review": {"burak", "ceren"},
		"g-qa": {"ceren"}, "g-security": {"deniz"}, "g-final": {"ayse", "ceren"}},
}

// approve appends approvals bound to the current subjects of the given gates.
func approve(t *testing.T, in *Input, plan map[string][]string) {
	t.Helper()
	digests, fs := SubjectDigests(*in)
	for gate, ids := range plan {
		d, ok := digests[gate]
		if !ok {
			t.Fatalf("no subject digest for %s (findings %v)", gate, fs)
		}
		for _, id := range ids {
			in.Approvals = append(in.Approvals, Approval{ApproverID: id, GateID: gate, Decision: DecisionApprove,
				SubjectDigest: d, PolicyDigest: in.PolicyDigest, Source: "signed", Ref: "approvals/" + gate + "-" + id + ".json"})
		}
	}
}

// approvedInput is refInput with every approval the tier needs.
func approvedInput(t *testing.T, tier Tier) Input {
	in := refInput(tier, "claude-code")
	approve(t, &in, approvalPlan[tier])
	return in
}

func hasCode(r Result, code string) bool {
	for _, c := range r.Codes {
		if c == code {
			return true
		}
	}
	return false
}

func hasFinding(r Result, f Finding) bool {
	for _, x := range r.Findings {
		if x == f {
			return true
		}
	}
	return false
}

func hasNotice(r Result, code, gate string) bool {
	for _, x := range r.Notices {
		if x.Code == code && x.GateID == gate {
			return true
		}
	}
	return false
}

func gateOf(r Result, id string) GateResult {
	for _, g := range r.Gates {
		if g.GateID == id {
			return g
		}
	}
	return GateResult{}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func requireCodes(t *testing.T, r Result, codes ...string) {
	t.Helper()
	if r.Result != ResultBlocked {
		t.Fatalf("result %s, want blocked; %s", r.Result, mustJSON(t, r))
	}
	for _, c := range codes {
		if !hasCode(r, c) {
			t.Fatalf("missing code %s in %v", c, r.Codes)
		}
	}
}

func requirePass(t *testing.T, r Result) {
	t.Helper()
	if r.Result != ResultPass || len(r.Codes) != 0 {
		t.Fatalf("want pass, got %s", mustJSON(t, r))
	}
}
