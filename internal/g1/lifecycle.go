package g1

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/barisakdas/aip/internal/govern"
)

// StatusReport is the `aip gate status` result (§2.7, §8). Valid is false when loading stopped or the
// event log is invalid (LIF-EVENT-INVALID) or disagrees with the stage entries (LIF-SUBMIT-MISMATCH);
// Stages is then empty and Findings says why. BlockedBy lists the blocking codes of the verdict (Result),
// sorted and unique; it is empty exactly when Result is pass.
type StatusReport struct {
	Phase        govern.Phase         `json:"phase"`
	Coverage     string               `json:"coverage"`
	Inputs       string               `json:"inputs"`
	ChangeID     string               `json:"changeId"`
	PolicyDigest string               `json:"policyDigest"`
	Valid        bool                 `json:"valid"`
	Result       string               `json:"result"`
	BlockedBy    []string             `json:"blockedBy"`
	Stages       []govern.StageStatus `json:"stages"`
	Resume       govern.Resume        `json:"resume"`
	Findings     []govern.Finding     `json:"findings"`
	// QuestionText maps each open blocking question id to its text, for the text output only (the JSON
	// form lists the ids; the text is in the change record).
	QuestionText map[string]string `json:"-"`
}

// Status loads one request and returns the lifecycle status of every stage with the resume block.
func Status(requestPath string, fsys FS) (StatusReport, error) {
	l, fs, err := Load(requestPath, fsys)
	if err != nil {
		return StatusReport{}, err
	}
	return statusOf(l, fs), nil
}

// statusOf builds the status report of a loaded request.
func statusOf(l *Loaded, fs []govern.Finding) StatusReport {
	rep := StatusReport{Phase: l.Input.Phase, Coverage: govern.Coverage, Inputs: govern.Inputs, PolicyDigest: l.Input.PolicyDigest,
		Result: string(govern.ResultBlocked), BlockedBy: []string{}, Stages: []govern.StageStatus{}, Findings: []govern.Finding{},
		Resume: govern.Resume{Actionable: []string{}, OpenQuestions: []string{}, MissingApprovals: []govern.GateNeed{}}}
	if l.Input.Change != nil {
		rep.ChangeID = l.Input.Change.ChangeID
	}
	if len(fs) > 0 {
		rep.Findings = fs
		for _, f := range sortFindings(fs) {
			if n := len(rep.BlockedBy); n == 0 || rep.BlockedBy[n-1] != f.Code {
				rep.BlockedBy = append(rep.BlockedBy, f.Code)
			}
		}
		return rep
	}
	st := govern.StatusOf(l.Input)
	rep.Result = string(st.Result.Result)
	rep.BlockedBy = append(rep.BlockedBy, st.Result.Codes...)
	rep.Stages, rep.Resume, rep.Findings = st.Stages, st.Resume, st.Findings
	rep.QuestionText = map[string]string{}
	for _, d := range l.Input.Change.Decisions {
		rep.QuestionText[d.ID] = d.Text
	}
	rep.Valid = len(rep.Findings) == 0
	return rep
}

// EventActor is an actor of an event document.
type EventActor struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Tool string `json:"tool,omitempty"`
}

// EventDoc is one g1-change-1 event in the field order of §2.7.
type EventDoc struct {
	Seq               int64       `json:"seq"`
	Type              string      `json:"type"`
	Stage             string      `json:"stage"`
	Actor             EventActor  `json:"actor"`
	At                string      `json:"at"`
	To                *EventActor `json:"to,omitempty"`
	Target            string      `json:"target,omitempty"`
	Reason            string      `json:"reason,omitempty"`
	DeliverableSHA256 string      `json:"deliverableSha256,omitempty"`
	Prev              string      `json:"prev"`
}

func eventDoc(ev govern.Event) *EventDoc {
	d := &EventDoc{Seq: ev.Seq, Type: ev.Type, Stage: ev.Stage, Actor: EventActor(ev.Actor), At: ev.At, Target: ev.Target,
		Reason: ev.Reason, DeliverableSHA256: ev.DeliverableSHA256, Prev: ev.Prev}
	if ev.To != nil {
		to := EventActor(*ev.To)
		d.To = &to
	}
	return d
}

// YAML renders the event as one item of the change.yaml events list (two-space indent, strings
// double-quoted), ready to append under `events:`.
func (d *EventDoc) YAML() string {
	var b strings.Builder
	q := strconv.Quote
	actor := func(key string, a *EventActor) {
		b.WriteString("    " + key + ":\n      kind: " + q(a.Kind) + "\n      id: " + q(a.ID) + "\n")
		if a.Tool != "" {
			b.WriteString("      tool: " + q(a.Tool) + "\n")
		}
	}
	b.WriteString("  - seq: " + strconv.FormatInt(d.Seq, 10) + "\n    type: " + q(d.Type) + "\n    stage: " + q(d.Stage) + "\n")
	actor("actor", &d.Actor)
	b.WriteString("    at: " + q(d.At) + "\n")
	if d.To != nil {
		actor("to", d.To)
	}
	for _, kv := range [][2]string{{"target", d.Target}, {"reason", d.Reason}, {"deliverableSha256", d.DeliverableSHA256}} {
		if kv[1] != "" {
			b.WriteString("    " + kv[0] + ": " + q(kv[1]) + "\n")
		}
	}
	b.WriteString("    prev: " + q(d.Prev) + "\n")
	return b.String()
}

// ProposeEvent reads one g1-event-request-1 file, loads the request it names (relative to the event
// request's directory) and builds the next event of the change's log: seq and prev follow the log, and a
// submit carries the SHA-256 of its deliverable (the request's deliverable path, else the stage entry's,
// read beneath the change directory). It returns the event when it would be legal as the next one, else
// the findings that refuse it (loading findings, LIF-EVENT-INVALID with the position, PER-FILL-NOT-ALLOWED,
// SOD-REVIEWER-IS-AUTHOR). It writes nothing.
func ProposeEvent(eventRequestPath string, fsys FS) (*EventDoc, []govern.Finding, error) {
	ld := &loader{fsys: fsys}
	_, er, err := ld.readDoc("event-request", eventRequestPath, "g1-event-request-1", MaxDocument)
	if err != nil {
		return nil, nil, err
	}
	if er == nil {
		return nil, sortFindings(ld.findings), nil
	}
	l, fs, err := Load(resolve(filepath.Dir(eventRequestPath), str(er, "request")), fsys)
	if err != nil {
		return nil, nil, err
	}
	if len(fs) > 0 {
		return nil, fs, nil
	}
	return proposeEvent(er, l, fsys)
}

// proposeEvent builds the next event of l's log from the event fields of er (a schema-valid
// g1-event-request-1 instance) and checks it, as `gate event` does.
func proposeEvent(er map[string]any, l *Loaded, fsys FS) (*EventDoc, []govern.Finding, error) {
	ev := mapEvent(er)
	ev.Seq, ev.Prev = govern.NextLink(l.Input.Change.Events)
	pos := strconv.FormatInt(ev.Seq, 10)
	if ev.Type == govern.EventSubmit {
		path := str(er, "deliverable")
		for _, st := range l.Input.Change.Stages {
			if path == "" && st.Stage == ev.Stage {
				path = st.Deliverable.Path
			}
		}
		if path == "" {
			return nil, []govern.Finding{{Code: govern.CodeLifEventInvalid, Ref: pos, Path: "/deliverable", Detail: govern.DetailFieldRequired + "deliverable"}}, nil
		}
		data, err := fsys.ReadFileBeneath(l.changeDir, path, MaxDeliverable)
		switch {
		case errors.Is(err, ErrTooLarge):
			return nil, []govern.Finding{{Code: CodeFileTooLarge, Ref: "deliverable:" + ev.Stage}}, nil
		case err != nil:
			return nil, []govern.Finding{{Code: CodeFileMissing, Ref: "deliverable:" + ev.Stage}}, nil
		}
		ev.DeliverableSHA256 = sha(data)
	} else if str(er, "deliverable") != "" {
		return nil, []govern.Finding{{Code: govern.CodeLifEventInvalid, Ref: pos, Path: "/deliverable", Detail: govern.DetailFieldForbidden + "deliverable"}}, nil
	}
	if fs := govern.CheckNextEvent(l.Input, ev); len(fs) > 0 {
		return nil, fs, nil
	}
	return eventDoc(ev), nil, nil
}
