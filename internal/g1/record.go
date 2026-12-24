package g1

// Canonical serialization of a g1-change-1 record (§8.1). The change commands own the record's format:
// they read it, map it to the model and write it back in exactly one form, so that the same record
// always has the same bytes. YAML: block style, keys in the order of §2.2, every string double-quoted,
// two-space indentation, LF line ends, UTF-8 without BOM. JSON: the same key order, two-space indentation,
// no HTML escaping, a final LF. Comments of a hand-written change.yaml are not preserved.

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/barisakdas/aip/internal/govern"
)

type recActor struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Tool string `json:"tool,omitempty"`
}

type recPolicy struct {
	PolicyID string `json:"policyId"`
	Revision int64  `json:"revision"`
	SHA256   string `json:"sha256"`
}

type recOverride struct {
	Tier   string `json:"tier"`
	Reason string `json:"reason"`
}

type recDeliverable struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type recSource struct {
	SourceID string `json:"sourceId"`
	Version  string `json:"version"`
	SHA256   string `json:"sha256"`
}

type recStage struct {
	Stage       string         `json:"stage"`
	Producer    recActor       `json:"producer"`
	Deliverable recDeliverable `json:"deliverable"`
	Sources     []recSource    `json:"sources"`
	Escalate    bool           `json:"escalate"`
	CreatedAt   string         `json:"createdAt"`
}

type recDecision struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	Stage      string    `json:"stage"`
	Text       string    `json:"text"`
	Status     string    `json:"status"`
	ResolvedBy *recActor `json:"resolvedBy,omitempty"`
	Resolution string    `json:"resolution,omitempty"`
}

type recChange struct {
	SchemaVersion string        `json:"schemaVersion"`
	ChangeID      string        `json:"changeId"`
	Title         string        `json:"title"`
	Requester     recActor      `json:"requester"`
	Policy        recPolicy     `json:"policy"`
	DeclaredRisk  string        `json:"declaredRisk,omitempty"`
	RiskOverride  *recOverride  `json:"riskOverride,omitempty"`
	Stages        []recStage    `json:"stages"`
	Decisions     []recDecision `json:"decisions"`
	Events        []*EventDoc   `json:"events"`
}

func recordOf(c *govern.Change) recChange {
	r := recChange{SchemaVersion: c.SchemaVersion, ChangeID: c.ChangeID, Title: c.Title,
		Requester:    recActor{Kind: c.Requester.Kind, ID: c.Requester.ID},
		Policy:       recPolicy{PolicyID: c.Policy.PolicyID, Revision: c.Policy.Revision, SHA256: c.Policy.SHA256},
		DeclaredRisk: string(c.DeclaredRisk), Stages: []recStage{}, Decisions: []recDecision{}, Events: []*EventDoc{}}
	if o := c.RiskOverride; o != nil {
		r.RiskOverride = &recOverride{Tier: string(o.Tier), Reason: o.Reason}
	}
	for _, s := range c.Stages {
		rs := recStage{Stage: s.Stage, Producer: recActor(s.Producer), Deliverable: recDeliverable{Path: s.Deliverable.Path, SHA256: s.Deliverable.SHA256},
			Sources: []recSource{}, Escalate: s.Escalate, CreatedAt: s.CreatedAt}
		for _, src := range s.Sources {
			rs.Sources = append(rs.Sources, recSource{SourceID: src.SourceID, Version: src.Version, SHA256: src.SHA256})
		}
		r.Stages = append(r.Stages, rs)
	}
	for _, d := range c.Decisions {
		rd := recDecision{ID: d.ID, Kind: d.Kind, Stage: d.Stage, Text: d.Text, Status: d.Status, Resolution: d.Resolution}
		if d.ResolvedBy != nil {
			rd.ResolvedBy = &recActor{Kind: d.ResolvedBy.Kind, ID: d.ResolvedBy.ID}
		}
		r.Decisions = append(r.Decisions, rd)
	}
	for _, ev := range c.Events {
		r.Events = append(r.Events, eventDoc(ev))
	}
	return r
}

// MarshalChange returns the canonical bytes of a change record: JSON when jsonForm is set, else YAML.
func MarshalChange(c *govern.Change, jsonForm bool) ([]byte, error) {
	r := recordOf(c)
	if jsonForm {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			return nil, err
		}
		return b.Bytes(), nil
	}
	return []byte(r.yaml()), nil
}

func (r recChange) yaml() string {
	var b strings.Builder
	q := strconv.Quote
	kv := func(indent, key, value string) { b.WriteString(indent + key + ": " + value + "\n") }
	actor := func(indent, key string, a recActor) {
		b.WriteString(indent + key + ":\n")
		kv(indent+"  ", "kind", q(a.Kind))
		kv(indent+"  ", "id", q(a.ID))
		if a.Tool != "" {
			kv(indent+"  ", "tool", q(a.Tool))
		}
	}
	kv("", "schemaVersion", q(r.SchemaVersion))
	kv("", "changeId", q(r.ChangeID))
	kv("", "title", q(r.Title))
	actor("", "requester", r.Requester)
	b.WriteString("policy:\n")
	kv("  ", "policyId", q(r.Policy.PolicyID))
	kv("  ", "revision", strconv.FormatInt(r.Policy.Revision, 10))
	kv("  ", "sha256", q(r.Policy.SHA256))
	if r.DeclaredRisk != "" {
		kv("", "declaredRisk", q(r.DeclaredRisk))
	}
	if o := r.RiskOverride; o != nil {
		b.WriteString("riskOverride:\n")
		kv("  ", "tier", q(o.Tier))
		kv("  ", "reason", q(o.Reason))
	}
	if len(r.Stages) == 0 {
		b.WriteString("stages: []\n")
	} else {
		b.WriteString("stages:\n")
	}
	for _, s := range r.Stages {
		kv("  - ", "stage", q(s.Stage))
		actor("    ", "producer", s.Producer)
		b.WriteString("    deliverable:\n")
		kv("      ", "path", q(s.Deliverable.Path))
		kv("      ", "sha256", q(s.Deliverable.SHA256))
		if len(s.Sources) == 0 {
			b.WriteString("    sources: []\n")
		} else {
			b.WriteString("    sources:\n")
		}
		for _, src := range s.Sources {
			kv("      - ", "sourceId", q(src.SourceID))
			kv("        ", "version", q(src.Version))
			kv("        ", "sha256", q(src.SHA256))
		}
		kv("    ", "escalate", strconv.FormatBool(s.Escalate))
		kv("    ", "createdAt", q(s.CreatedAt))
	}
	if len(r.Decisions) == 0 {
		b.WriteString("decisions: []\n")
	} else {
		b.WriteString("decisions:\n")
	}
	for _, d := range r.Decisions {
		kv("  - ", "id", q(d.ID))
		kv("    ", "kind", q(d.Kind))
		kv("    ", "stage", q(d.Stage))
		kv("    ", "text", q(d.Text))
		kv("    ", "status", q(d.Status))
		if d.ResolvedBy != nil {
			actor("    ", "resolvedBy", *d.ResolvedBy)
		}
		if d.Resolution != "" {
			kv("    ", "resolution", q(d.Resolution))
		}
	}
	if len(r.Events) == 0 {
		b.WriteString("events: []\n")
	} else {
		b.WriteString("events:\n")
	}
	for _, ev := range r.Events {
		b.WriteString(ev.YAML())
	}
	return b.String()
}
