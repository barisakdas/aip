package g1

import (
	"sort"

	"github.com/barisakdas/aip/internal/govern"
)

// MaxBriefPaths caps the changed paths a brief lists; the rest is counted in PathsOmitted.
const MaxBriefPaths = 200

// Brief is what a human approves (§8, `gate subject`): the computed risk and every assumption, built
// only from the loaded inputs and the evaluation of the same request. It is display only and never
// changes a verdict.
type Brief struct {
	Tier         govern.Tier       `json:"tier"`
	PolicyChange bool              `json:"policyChange"`
	Paths        []govern.PathRisk `json:"paths"`
	PathsOmitted int               `json:"pathsOmitted"`
	Stages       []BriefStage      `json:"stages"`
	Decisions    []BriefDecision   `json:"decisions"`
	Checks       []BriefCheck      `json:"checks"`
	Gates        []BriefGate       `json:"gates"`
}

// BriefActor is a producer or resolver as the change record declares it.
type BriefActor struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Tool string `json:"tool,omitempty"`
}

// BriefDeliverable is a stage deliverable; SHA256 is the digest of the file as read ("" when absent).
type BriefDeliverable struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// BriefSource is one cited source.
type BriefSource struct {
	SourceID string `json:"sourceId"`
	Version  string `json:"version"`
}

// BriefStage is one policy stage and, when the change has an entry for it, that entry.
type BriefStage struct {
	Stage       string            `json:"stage"`
	Persona     string            `json:"persona"`
	Producer    *BriefActor       `json:"producer,omitempty"`
	Deliverable *BriefDeliverable `json:"deliverable,omitempty"`
	Sources     []BriefSource     `json:"sources"`
	Escalate    bool              `json:"escalate"`
	// Lifecycle is the stage's lifecycle summary (§2.7); absent when the event log is invalid.
	Lifecycle *BriefLifecycle `json:"lifecycle,omitempty"`
}

// BriefLifecycle summarizes one stage's event log: state, holder, returns (ReturnLimit marks a stage
// returned more than lifecycle.maxReturns times, whose gate is therefore human) and the proof of order.
type BriefLifecycle struct {
	State       string      `json:"state"`
	Holder      *BriefActor `json:"holder,omitempty"`
	Returns     int         `json:"returns"`
	ReturnLimit bool        `json:"returnLimit"`
	Order       string      `json:"order"`
}

// BriefDecision is one decision log entry, in full.
type BriefDecision struct {
	ID         string      `json:"id"`
	Kind       string      `json:"kind"`
	Stage      string      `json:"stage,omitempty"`
	Status     string      `json:"status"`
	Text       string      `json:"text"`
	Resolution string      `json:"resolution,omitempty"`
	ResolvedBy *BriefActor `json:"resolvedBy,omitempty"`
}

// Check outcomes a brief adds to the g1-checks-1 values.
const (
	OutcomeMissing     = "missing"      // checks were supplied without this one
	OutcomeNotSupplied = "not-supplied" // design phase: no checks are read
)

// BriefCheck is one check required at the effective tier and the stages requiring it.
type BriefCheck struct {
	CheckID string   `json:"checkId"`
	Outcome string   `json:"outcome"`
	Stages  []string `json:"stages"`
}

// BriefGate is one gate of the evaluation: its mode and approvals counted / required.
type BriefGate struct {
	GateID    string `json:"gateId"`
	Stage     string `json:"stage,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Approvals int    `json:"approvals"`
	Required  int    `json:"required"`
}

func briefActor(a govern.Actor) *BriefActor { return &BriefActor{Kind: a.Kind, ID: a.ID, Tool: a.Tool} }

// buildBrief assembles the brief of a loaded input and its evaluation result. Stages follow the policy,
// decisions the change record with open items first, checks their id.
func buildBrief(in govern.Input, st govern.Status) *Brief {
	r := st.Result
	life := map[string]*BriefLifecycle{}
	for _, s := range st.Stages {
		bl := &BriefLifecycle{State: s.State, Returns: s.Returns, ReturnLimit: s.ReturnLimit, Order: s.Order}
		if s.Holder != nil {
			bl.Holder = &BriefActor{Kind: s.Holder.Kind, ID: s.Holder.ID, Tool: s.Holder.Tool}
		}
		life[s.Stage] = bl
	}
	b := &Brief{Tier: r.Risk.Tier, PolicyChange: r.Risk.PolicyChange, Paths: r.Risk.Paths,
		Stages: []BriefStage{}, Decisions: []BriefDecision{}, Checks: []BriefCheck{}, Gates: []BriefGate{}}
	if len(b.Paths) > MaxBriefPaths {
		b.PathsOmitted = len(b.Paths) - MaxBriefPaths
		b.Paths = b.Paths[:MaxBriefPaths]
	}
	entries := map[string]*govern.ChangeStage{}
	for i := range in.Change.Stages {
		entries[in.Change.Stages[i].Stage] = &in.Change.Stages[i]
	}
	required := map[string][]string{}
	for _, st := range in.Policy.Stages {
		bs := BriefStage{Stage: st.ID, Persona: st.Persona, Sources: []BriefSource{}, Lifecycle: life[st.ID]}
		if e := entries[st.ID]; e != nil {
			bs.Producer = briefActor(e.Producer)
			bs.Deliverable = &BriefDeliverable{Path: e.Deliverable.Path, SHA256: in.Deliverables[st.ID].SHA256}
			bs.Escalate = e.Escalate
			for _, s := range e.Sources {
				bs.Sources = append(bs.Sources, BriefSource{SourceID: s.SourceID, Version: s.Version})
			}
		}
		b.Stages = append(b.Stages, bs)
		for _, c := range st.RequiredChecks.At(r.Risk.Tier) {
			required[c] = append(required[c], st.ID)
		}
	}
	for _, d := range in.Change.Decisions {
		bd := BriefDecision{ID: d.ID, Kind: d.Kind, Stage: d.Stage, Status: d.Status, Text: d.Text, Resolution: d.Resolution}
		if d.ResolvedBy != nil {
			bd.ResolvedBy = briefActor(*d.ResolvedBy)
		}
		b.Decisions = append(b.Decisions, bd)
	}
	sort.SliceStable(b.Decisions, func(i, j int) bool {
		return b.Decisions[i].Status == "open" && b.Decisions[j].Status != "open"
	})
	outcomes := map[string]string{}
	if in.Checks != nil {
		for _, c := range in.Checks.Results {
			outcomes[c.CheckID] = c.Outcome
		}
	}
	for id, stages := range required {
		outcome, ok := outcomes[id]
		switch {
		case in.Checks == nil:
			outcome = OutcomeNotSupplied
		case !ok:
			outcome = OutcomeMissing
		}
		b.Checks = append(b.Checks, BriefCheck{CheckID: id, Outcome: outcome, Stages: stages})
	}
	sort.Slice(b.Checks, func(i, j int) bool { return b.Checks[i].CheckID < b.Checks[j].CheckID })
	for _, g := range r.Gates {
		b.Gates = append(b.Gates, BriefGate{GateID: g.GateID, Stage: g.Stage, Mode: g.Mode, Approvals: g.Approvals, Required: g.Required})
	}
	return b
}
