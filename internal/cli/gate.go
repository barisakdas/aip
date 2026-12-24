package cli

// G1 candidate commands (IC-02 revision 4, ic02-cli-4): gate check, gate subject, gate status, gate
// event and approval sign. The work is done by internal/g1; this file only renders. A local pass is never authority.

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/barisakdas/aip/internal/g1"
	"github.com/barisakdas/aip/internal/govern"
)

const g1Trailer = "coverage: g1-candidate\ninputs: supplied\nauthority: a local pass is never authority; a signature proves possession of a key, not who typed\n"

// textSafe quotes a value that is empty or holds a space, control or non-printable character, so a
// text line can never be split or forged by input.
func textSafe(s string) string {
	if s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r == ' ' || !unicode.IsPrint(r) }) {
		return s
	}
	return strconv.Quote(s)
}

// maxTextRow is the number of code points of a free text a status row shows before it is cut.
const maxTextRow = 160

// clip cuts s after max code points and marks the cut with "...".
func clip(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max]) + "..."
}

func findingLine(kind string, f govern.Finding) string {
	var b strings.Builder
	b.WriteString(kind + " " + textSafe(f.Code))
	for _, kv := range [][2]string{{"gate", f.GateID}, {"stage", f.Stage}, {"path", f.Path}, {"ref", f.Ref}, {"detail", f.Detail}} {
		if kv[1] != "" {
			b.WriteString(" " + kv[0] + "=" + textSafe(kv[1]))
		}
	}
	return b.String() + "\n"
}

// layerLines writes one "layer <policyId> <revision> <sha256>" row per policy layer, effective last.
func layerLines(t *strings.Builder, layers []govern.PolicyLayer) {
	for _, l := range layers {
		fmt.Fprintf(t, "layer %s %d %s\n", textSafe(l.PolicyID), l.Revision, textSafe(l.SHA256))
	}
}

// fields renders " key=value" for every non-empty value, each value through textSafe.
func fields(kv ...string) string {
	var b strings.Builder
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			b.WriteString(" " + kv[i] + "=" + textSafe(kv[i+1]))
		}
	}
	return b.String()
}

func actorText(a *g1.BriefActor) string {
	if a == nil {
		return ""
	}
	return a.Kind + ":" + a.ID
}

// briefLines writes the approval brief, one "brief ..." row per item. Every input value goes through
// textSafe, so no input can split a row or forge another.
func briefLines(t *strings.Builder, b *g1.Brief) {
	risk := "brief risk " + textSafe(string(b.Tier))
	if b.PolicyChange {
		risk += " policy-change"
	}
	t.WriteString(risk + "\n")
	for _, p := range b.Paths {
		tier := string(p.Tier)
		if p.ChangeRecord {
			tier = "change-record"
		}
		t.WriteString("brief path " + textSafe(tier) + " " + textSafe(p.Path))
		for _, rule := range p.Rules {
			t.WriteString(" " + textSafe(rule))
		}
		t.WriteString("\n")
	}
	if b.PathsOmitted > 0 {
		fmt.Fprintf(t, "brief paths-omitted %d\n", b.PathsOmitted)
	}
	for _, s := range b.Stages {
		t.WriteString("brief stage " + textSafe(s.Stage) + fields("persona", s.Persona))
		if s.Producer != nil {
			t.WriteString(fields("producer", actorText(s.Producer), "tool", s.Producer.Tool))
		}
		if d := s.Deliverable; d != nil {
			sum := d.SHA256
			if sum == "" {
				sum = "missing"
			}
			t.WriteString(fields("deliverable", d.Path, "sha256", sum))
		}
		fmt.Fprintf(t, " escalate=%t\n", s.Escalate)
		for _, src := range s.Sources {
			t.WriteString("brief source " + textSafe(s.Stage) + " " + textSafe(src.SourceID) + " " + textSafe(src.Version) + "\n")
		}
		if lc := s.Lifecycle; lc != nil {
			t.WriteString("brief lifecycle " + textSafe(s.Stage) + " " + textSafe(lc.State) + fields("holder", actorText(lc.Holder)))
			fmt.Fprintf(t, " returns=%d", lc.Returns)
			if lc.ReturnLimit {
				t.WriteString(" return-limit")
			}
			t.WriteString(" order=" + textSafe(lc.Order) + "\n")
		}
	}
	for _, d := range b.Decisions {
		t.WriteString("brief decision " + textSafe(d.ID) + fields("kind", d.Kind, "stage", d.Stage, "status", d.Status, "text", d.Text,
			"resolution", d.Resolution, "resolvedBy", actorText(d.ResolvedBy)) + "\n")
	}
	for _, c := range b.Checks {
		t.WriteString("brief check " + textSafe(c.CheckID) + " " + textSafe(c.Outcome))
		for _, s := range c.Stages {
			t.WriteString(" " + textSafe(s))
		}
		t.WriteString("\n")
	}
	for _, g := range b.Gates {
		mode := g.Mode
		if mode == "" {
			mode = "-"
		}
		fmt.Fprintf(t, "brief gate %s %s %d/%d\n", textSafe(g.GateID), textSafe(mode), g.Approvals, g.Required)
	}
}

// subjectData is the gate subject result plus its outcome.
type subjectData struct {
	Result string `json:"result"`
	g1.SubjectReport
}

// signRefusal is the approval sign result when nothing was signed.
type signRefusal struct {
	Signed   bool             `json:"signed"`
	Findings []govern.Finding `json:"findings"`
}

func renderGateCheck(in invocation, r govern.Result) ([]byte, int, error) {
	pass := r.Result == govern.ResultPass
	if r.Codes == nil || r.Findings == nil || r.Notices == nil || r.Gates == nil || pass != (len(r.Codes) == 0 && len(r.Findings) == 0) ||
		(!pass && r.Result != govern.ResultBlocked) || r.Coverage != govern.Coverage || r.Inputs != govern.Inputs {
		return nil, 1, errInternal
	}
	var t strings.Builder
	t.WriteString("aip " + in.command + ": " + r.Result + "\n")
	t.WriteString("phase: " + textSafe(string(r.Phase)) + "\nchange: " + textSafe(r.ChangeID) + "\npolicy: " + textSafe(r.PolicyDigest) + "\n")
	layerLines(&t, r.PolicyLayers)
	risk := "risk: " + textSafe(string(r.Risk.Tier))
	if r.Risk.PolicyChange {
		risk += " policy-change"
	}
	if r.Risk.Override != "" {
		risk += " override=" + r.Risk.Override
	}
	t.WriteString(risk + "\n")
	for _, p := range r.Risk.Paths {
		tier := string(p.Tier)
		if p.ChangeRecord {
			tier = "change-record"
		}
		t.WriteString("path " + textSafe(tier) + " " + textSafe(p.Path))
		for _, rule := range p.Rules {
			t.WriteString(" " + textSafe(rule))
		}
		t.WriteString("\n")
	}
	for _, g := range r.Gates {
		mode := g.Mode
		if mode == "" {
			mode = "-"
		}
		fmt.Fprintf(&t, "gate %s %s %s %d/%d", textSafe(g.GateID), mode, g.Status, g.Approvals, g.Required)
		for _, c := range g.Codes {
			t.WriteString(" " + textSafe(c))
		}
		t.WriteString("\n")
	}
	headPolicy := false
	for _, f := range r.Findings {
		t.WriteString(findingLine("finding", f))
		headPolicy = headPolicy || f.Code == govern.CodeAdpStale && f.Detail == govern.DetailHeadPolicy
	}
	if headPolicy {
		t.WriteString("hint: this pull request changes the policy: set the aip-policy-digest line of every adapter to the SHA-256 of the changed policy file, in this same pull request\n")
	}
	for _, f := range r.Notices {
		t.WriteString(findingLine("notice", f))
	}
	t.WriteString(g1Trailer)
	if pass {
		b, err := encode(in, r, nil, t.String())
		return b, 0, err
	}
	d := diagnosticFor("validation_failed")
	b, err := encode(in, r, &d, t.String())
	return b, 4, err
}

func renderGateSubject(in invocation, rep g1.SubjectReport) ([]byte, int, error) {
	if rep.Gates == nil || rep.Findings == nil || (len(rep.Gates) == 0 && len(rep.Findings) == 0) {
		return nil, 1, errInternal
	}
	data := subjectData{Result: "complete", SubjectReport: rep}
	if len(rep.Findings) > 0 {
		data.Result = "incomplete"
	}
	var t strings.Builder
	t.WriteString("aip gate subject: " + data.Result + "\n")
	t.WriteString("phase: " + textSafe(string(rep.Phase)) + "\nchange: " + textSafe(rep.ChangeID) + "\npolicy: " + textSafe(rep.PolicyDigest) + "\n")
	layerLines(&t, rep.PolicyLayers)
	for _, g := range rep.Gates {
		t.WriteString("gate " + textSafe(g.GateID) + " " + textSafe(g.SubjectDigest) + "\n")
	}
	if rep.Brief != nil {
		briefLines(&t, rep.Brief)
	}
	for _, f := range rep.Findings {
		t.WriteString(findingLine("finding", f))
	}
	t.WriteString(g1Trailer)
	if len(rep.Findings) == 0 {
		b, err := encode(in, data, nil, t.String())
		return b, 0, err
	}
	d := diagnosticFor("validation_failed")
	b, err := encode(in, data, &d, t.String())
	return b, 4, err
}

func statusActorText(a *govern.StatusActor) string {
	if a == nil {
		return ""
	}
	return a.Kind + ":" + a.ID
}

// renderGateStatus prints the verdict's blocking codes ("blocked-by"), one "stage" row and its "next" rows
// per stage, then the resume block. Exit 0 when the event log is valid, 4 otherwise.
func renderGateStatus(in invocation, rep g1.StatusReport) ([]byte, int, error) {
	if rep.Stages == nil || rep.Findings == nil || rep.BlockedBy == nil || rep.Valid != (len(rep.Findings) == 0) || (rep.Valid && len(rep.Stages) == 0) ||
		(rep.Result == govern.ResultPass) != (len(rep.BlockedBy) == 0) {
		return nil, 1, errInternal
	}
	var t strings.Builder
	state := "valid"
	if !rep.Valid {
		state = "invalid"
	}
	t.WriteString("aip " + in.command + ": " + state + "\n")
	t.WriteString("phase: " + textSafe(string(rep.Phase)) + "\nchange: " + textSafe(rep.ChangeID) + "\npolicy: " + textSafe(rep.PolicyDigest) +
		"\nresult: " + textSafe(rep.Result) + "\n")
	if len(rep.BlockedBy) > 0 {
		t.WriteString("blocked-by")
		for _, c := range rep.BlockedBy {
			t.WriteString(" " + textSafe(c))
		}
		t.WriteString("\n")
	}
	for _, s := range rep.Stages {
		t.WriteString("stage " + textSafe(s.Stage) + " " + textSafe(s.State) + fields("holder", statusActorText(s.Holder), "tool", toolOf(s.Holder)))
		fmt.Fprintf(&t, " stale=%t", s.Stale)
		t.WriteString(fields("takeover-after", s.TakeoverAfter))
		fmt.Fprintf(&t, " returns=%d", s.Returns)
		if s.ReturnLimit {
			t.WriteString(" return-limit")
		}
		if s.LastSeq > 0 {
			fmt.Fprintf(&t, " last=%d@%s", s.LastSeq, textSafe(s.LastAt))
		}
		t.WriteString(fields("gate", s.GateID, "status", s.Gate, "order", s.Order) + "\n")
		for _, n := range s.Next {
			t.WriteString("next " + textSafe(s.Stage) + " " + textSafe(n.Type) + " by=" + textSafe(n.By) +
				fields("actor", n.ActorID, "kinds", strings.Join(n.Kinds, ","), "targets", strings.Join(n.Targets, ",")) + "\n")
		}
	}
	for _, id := range rep.Resume.Actionable {
		t.WriteString("resume actionable " + textSafe(id) + "\n")
	}
	for _, id := range rep.Resume.OpenQuestions {
		t.WriteString("resume question " + textSafe(id) + fields("text", clip(rep.QuestionText[id], maxTextRow)) + "\n")
	}
	for _, g := range rep.Resume.MissingApprovals {
		fmt.Fprintf(&t, "resume approvals %s %d/%d\n", textSafe(g.GateID), g.Approvals, g.Required)
	}
	for _, f := range rep.Findings {
		t.WriteString(findingLine("finding", f))
	}
	t.WriteString(g1Trailer)
	if rep.Valid {
		b, err := encode(in, rep, nil, t.String())
		return b, 0, err
	}
	d := diagnosticFor("validation_failed")
	b, err := encode(in, rep, &d, t.String())
	return b, 4, err
}

func toolOf(a *govern.StatusActor) string {
	if a == nil {
		return ""
	}
	return a.Tool
}

// eventData is the gate event result: the event and its YAML rendering, or the refusal findings.
type eventData struct {
	Legal    bool             `json:"legal"`
	Event    *g1.EventDoc     `json:"event,omitempty"`
	YAML     string           `json:"yaml,omitempty"`
	Findings []govern.Finding `json:"findings"`
}

// renderGateEvent prints a legal event as one compact JSON line followed by its change.yaml rendering;
// a refused event as findings with exit 4. Nothing is written to a file.
func renderGateEvent(in invocation, ev *g1.EventDoc, findings []govern.Finding) ([]byte, int, error) {
	if (ev == nil) == (len(findings) == 0) {
		return nil, 1, errInternal
	}
	if ev != nil {
		doc, err := json.Marshal(ev)
		if err != nil {
			return nil, 1, err
		}
		y := ev.YAML()
		b, err := encode(in, eventData{Legal: true, Event: ev, YAML: y, Findings: []govern.Finding{}}, nil,
			"aip gate event: legal\n"+string(doc)+"\n"+y)
		return b, 0, err
	}
	var t strings.Builder
	t.WriteString("aip gate event: refused\n")
	for _, f := range findings {
		t.WriteString(findingLine("finding", f))
	}
	t.WriteString("legal: false\n")
	d := diagnosticFor("validation_failed")
	b, err := encode(in, eventData{Legal: false, Findings: findings}, &d, t.String())
	return b, 4, err
}

func renderApprovalSign(in invocation, a *g1.Approval, findings []govern.Finding) ([]byte, int, error) {
	if (a == nil) == (len(findings) == 0) {
		return nil, 1, errInternal
	}
	if a != nil {
		doc, err := a.Marshal()
		if err != nil {
			return nil, 1, err
		}
		b, err := encode(in, a, nil, string(doc)+"\n")
		return b, 0, err
	}
	var t strings.Builder
	t.WriteString("aip approval sign: refused\n")
	for _, f := range findings {
		t.WriteString(findingLine("finding", f))
	}
	t.WriteString("signed: false\n")
	d := diagnosticFor("validation_failed")
	b, err := encode(in, signRefusal{Signed: false, Findings: findings}, &d, t.String())
	return b, 4, err
}
