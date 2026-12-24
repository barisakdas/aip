package g1

// Change-record authoring: the `aip change` commands (§8.1). They are conveniences. Each one plans its
// write from what it read (Plan*), and Commit performs it; the CLI skips Commit for --dry-run. A plan
// changes files only inside <repo>/.ai/changes/<changeId>/: the change file or
// approvals/<gate>-<approver>.json. Conversion installs one record and removes its old representation.
// Events are built and checked exactly as `gate event` builds and
// checks them, approvals are signed exactly as `approval sign` signs them, and before any write the new
// bytes are parsed again with the strict loader and the schema and, for an event, replayed. The gate
// verdict never depends on which tool wrote the record.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/barisakdas/aip/internal/authority"
	"github.com/barisakdas/aip/internal/govern"
)

// Change command codes (§8.1). None carries an input value or a file system path; Path names the
// command-line flag when one is at fault.
const (
	// CodeArgInvalid: a command-line value has the wrong form (Path = the flag).
	CodeArgInvalid = "CHG-ARG-INVALID"
	// CodeRecordExists: change init found a change file already.
	CodeRecordExists = "CHG-RECORD-EXISTS"
	// CodeConcurrent: the file changed between the read the write was planned from and the write.
	CodeConcurrent = "CHG-CONCURRENT-MODIFICATION"
	// CodeLocked: another change command holds the change directory's lock file; retry.
	CodeLocked = "CHG-LOCKED"
	// CodePathUnsafe: a link, reparse point or non-directory lies on the path of the write.
	CodePathUnsafe = "CHG-PATH-UNSAFE"
	// CodeWriteFailed: the file system refused the write; nothing was replaced.
	CodeWriteFailed = "CHG-WRITE-FAILED"
	// CodeRecordInvalid: the bytes about to be written would not read back as the intended record.
	CodeRecordInvalid = "CHG-RECORD-INVALID"
	// CodeKeyInsideRepo: the private key file lies inside the repository.
	CodeKeyInsideRepo = "CHG-KEY-INSIDE-REPO"
	// CodeSubjectRequired: the gate binds the content tree, so it can be approved only with --subject.
	CodeSubjectRequired = "CHG-SUBJECT-REQUIRED"
	// CodeApprovalName: approvals/<gate>-<approver>.json would not be an accepted approval file name.
	CodeApprovalName = "CHG-APPROVAL-NAME-INVALID"
	// CodeDecisionUnknown, CodeDecisionExists, CodeDecisionStatus: decision add/resolve refusals.
	CodeDecisionUnknown = "CHG-DECISION-UNKNOWN"
	CodeDecisionExists  = "CHG-DECISION-EXISTS"
	CodeDecisionStatus  = "CHG-DECISION-STATUS-INVALID"
	// CodeTooLargeForYAML: the record written as change.yaml (or change.yml) would exceed the YAML limits
	// of D3 (65,536 bytes, 2,048 parser events); `change convert --format json` moves it to change.json.
	CodeTooLargeForYAML = "CHG-RECORD-TOO-LARGE-FOR-YAML"
	// CodePolicyCurrent: change repin found the record already pinned to the policy file's id, revision
	// and digest.
	CodePolicyCurrent = "CHG-POLICY-CURRENT"
)

// DefaultPolicyPath is the repository-relative policy file the change commands read by default.
const DefaultPolicyPath = ".ai/standards/aip-governance.yaml"

// DefaultValidHours is the default approval lifetime of `change approve`, capped by approvalMaxAgeDays.
const DefaultValidHours = 168

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

var hexPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

// Target is what every change command works on.
type Target struct {
	Repo         string // repository root (the checkout)
	ChangeID     string
	Policy       string // policy file; "" means <Repo>/.ai/standards/aip-governance.yaml
	PolicyPath   string // repository-relative policy path (request policyPath); "" means DefaultPolicyPath
	Subject      string // supplied subject; set: merge phase
	Checks       string
	Attestations string
	At           string   // the time the command acts at: event time, approval issuedAt, evaluation now
	Parents      []string // parent policy layers (the request's parentPolicies), most general first
}

func (t Target) policyFile() string {
	if t.Policy != "" {
		return t.Policy
	}
	return filepath.Join(t.Repo, filepath.FromSlash(DefaultPolicyPath))
}

func (t Target) changeRel() string { return govern.ChangeDirOf(t.ChangeID) }

// PolicyFileForHint is the policy file the target reads, as the hint of a missing file names it.
func (t Target) PolicyFileForHint() string { return t.policyFile() }

// ChangeDirForHint is the change directory the target reads, as the hint of a missing file names it.
func (t Target) ChangeDirForHint() string {
	return filepath.Join(t.Repo, filepath.FromSlash(t.changeRel()))
}

func argInvalid(flag string) govern.Finding { return govern.Finding{Code: CodeArgInvalid, Path: flag} }

// check validates the target's own values.
func (t Target) check() []govern.Finding {
	var out []govern.Finding
	if !idPattern.MatchString(t.ChangeID) {
		out = append(out, argInvalid("--change"))
	}
	if _, err := authority.ParseTime(t.At); err != nil {
		out = append(out, argInvalid("--at"))
	}
	if t.Repo == "" {
		out = append(out, argInvalid("--repo"))
	}
	return out
}

// request is the g1-request-1 the command evaluates, built in memory (no request file is written).
func (t Target) request() map[string]any {
	pp := t.PolicyPath
	if pp == "" {
		pp = DefaultPolicyPath
	}
	req := map[string]any{"schemaVersion": "g1-request-1", "phase": string(govern.PhaseDesign), "now": t.At,
		"policy": t.policyFile(), "policyPath": pp, "repoRoot": t.Repo,
		"change": filepath.Join(t.Repo, filepath.FromSlash(t.changeRel()))}
	if t.Subject != "" {
		req["phase"] = string(govern.PhaseMerge)
		req["subject"] = t.Subject
	}
	if t.Checks != "" {
		req["checks"] = t.Checks
	}
	if t.Attestations != "" {
		req["attestations"] = t.Attestations
	}
	if len(t.Parents) > 0 {
		parents := make([]any, len(t.Parents))
		for i, p := range t.Parents {
			parents[i] = p
		}
		req["parentPolicies"] = parents
	}
	return req
}

func (t Target) load(fsys FS) (*Loaded, []govern.Finding, error) {
	if fs := t.check(); len(fs) > 0 {
		return &Loaded{}, sortFindings(fs), nil
	}
	return loadMemory(t.request(), fsys)
}

// Write is one planned file write. Path is repository-relative (POSIX); Data the complete new bytes.
type Write struct {
	Path   string `json:"path"`
	Effect string `json:"effect"`
	Data   []byte `json:"-"`
	// Remove marks the removal of rel (change convert removes the YAML file it converted): the file is
	// removed only while its bytes still equal old.
	Remove  bool `json:"-"`
	repo    string
	old     []byte
	existed bool
	// replacement binds the surviving file before an old record is removed.
	replacement *Write
}

// Plan is what a change command will do: the write, and what it shows the user.
type Plan struct {
	Writes        []Write
	Event         *EventDoc
	Approval      *Approval
	Brief         *Brief
	GateID        string
	SubjectDigest string
	// Warnings say why the written file may not have the effect the user expects (for example an
	// approval that will not count); Notes say what the write discarded. Neither ever refuses.
	Warnings []string
	Notes    []string
}

// Commit performs the plan's writes and reports any refused operation. A two-step
// conversion can leave its JSON replacement in place for a verified retry.
func Commit(wfs WriteFS, p *Plan) []govern.Finding {
	for _, w := range p.Writes {
		ref := "change"
		if strings.Contains(w.Path, "/"+approvalsSubdir+"/") {
			ref = "approval"
		}
		if w.Remove {
			if w.replacement != nil {
				b, err := wfs.ReadFileBeneath(w.repo, w.replacement.Path, MaxChange)
				if err != nil || !bytes.Equal(b, w.replacement.Data) {
					return []govern.Finding{writeFinding(ref, ErrConcurrent)}
				}
			}
			if err := wfs.RemoveBeneath(w.repo, w.Path, w.old); err != nil {
				return []govern.Finding{writeFinding(ref, err)}
			}
			continue
		}
		if err := wfs.MkdirAllBeneath(w.repo, path.Dir(w.Path)); err != nil {
			return []govern.Finding{writeFinding(ref, err)}
		}
		if err := wfs.ReplaceBeneath(w.repo, w.Path, w.old, w.existed, w.Data); err != nil {
			return []govern.Finding{writeFinding(ref, err)}
		}
	}
	return nil
}

// LockChange takes the lock file of the change directory (LockFile) for one writing command, which
// holds it across its whole read, plan, compare and rename, so its plan is built from the bytes it
// replaces. init creates the change directory first (and .ai/, .ai/changes/); every other command
// locks only an existing change directory. When the target is invalid or the directory is absent
// nothing is created and the returned unlock does nothing: the plan then refuses. A held lock is
// CHG-LOCKED.
func LockChange(wfs WriteFS, t Target, create bool) (func(), []govern.Finding) {
	none := func() {}
	if len(t.check()) > 0 {
		return none, nil
	}
	if fi, err := wfs.Lstat(t.Repo); err != nil || !fi.IsDir() {
		return none, nil
	}
	rel := t.changeRel()
	if create {
		// No directory is created for an init that will refuse anyway for want of a policy file (for
		// example one run from a subdirectory).
		if fi, err := wfs.Lstat(t.policyFile()); err != nil || !fi.Mode().IsRegular() {
			return none, nil
		}
		if err := wfs.MkdirAllBeneath(t.Repo, rel); err != nil {
			return none, []govern.Finding{writeFinding("change", err)}
		}
	} else if fi, err := wfs.Lstat(filepath.Join(t.Repo, filepath.FromSlash(rel))); err != nil || !fi.IsDir() {
		return none, nil
	}
	unlock, err := wfs.LockBeneath(t.Repo, rel+"/"+LockFile)
	if err != nil {
		return none, []govern.Finding{writeFinding("change", err)}
	}
	return unlock, nil
}

func writeFinding(ref string, err error) govern.Finding {
	switch {
	case errors.Is(err, ErrLocked):
		return govern.Finding{Code: CodeLocked, Ref: ref}
	case errors.Is(err, ErrConcurrent):
		return govern.Finding{Code: CodeConcurrent, Ref: ref}
	case errors.Is(err, ErrNotRegular), errors.Is(err, ErrBadPath):
		return govern.Finding{Code: CodePathUnsafe, Ref: ref}
	}
	return govern.Finding{Code: CodeWriteFailed, Ref: ref}
}

// actorArg parses "kind:id" or, with tool set, "kind:id[:tool]".
func actorArg(s string, tool bool) (govern.Actor, bool) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 && !(tool && len(parts) == 3) {
		return govern.Actor{}, false
	}
	a := govern.Actor{Kind: parts[0], ID: parts[1]}
	if len(parts) == 3 {
		a.Tool = parts[2]
		if !idPattern.MatchString(a.Tool) {
			return govern.Actor{}, false
		}
	}
	return a, (a.Kind == "human" || a.Kind == "agent") && idPattern.MatchString(a.ID)
}

func actorMap(a govern.Actor) map[string]any {
	m := map[string]any{"kind": a.Kind, "id": a.ID}
	if a.Tool != "" {
		m["tool"] = a.Tool
	}
	return m
}

// MaxSourceFile is the largest local file `--source <id>@<version>@file:<path>` hashes.
const MaxSourceFile = MaxSubject

// sourceArg parses "<sourceId>@<version>@<sha256>" (the version may itself hold "@"), or
// "<sourceId>@<version>@file:<path>": then the digest is the SHA-256 of the bytes of that local file (a
// saved copy of exactly what was read from the source), resolved against the current directory.
func sourceArg(fsys FS, s string) (govern.SourceCitation, bool) {
	i := strings.Index(s, "@")
	if k := strings.LastIndex(s, "@file:"); k > i && i >= 0 {
		data, err := fsys.ReadFile(s[k+len("@file:"):], MaxSourceFile)
		c := govern.SourceCitation{SourceID: s[:i], Version: s[i+1 : k], SHA256: sha(data)}
		return c, err == nil && idPattern.MatchString(c.SourceID) && c.Version != ""
	}
	j := strings.LastIndex(s, "@")
	if i < 0 || j <= i+1 {
		return govern.SourceCitation{}, false
	}
	c := govern.SourceCitation{SourceID: s[:i], Version: s[i+1 : j], SHA256: s[j+1:]}
	return c, idPattern.MatchString(c.SourceID) && hexPattern.MatchString(c.SHA256)
}

// copyChange copies the record deeply enough that appending or editing never touches the loaded one.
func copyChange(c *govern.Change) *govern.Change {
	n := *c
	n.Stages = append([]govern.ChangeStage(nil), c.Stages...)
	n.Decisions = append([]govern.Decision(nil), c.Decisions...)
	n.Events = append([]govern.Event(nil), c.Events...)
	return &n
}

// encodeRecord returns the canonical bytes of c for the change file name and the record they read back
// as. It refuses bytes that do not parse strictly, do not validate, exceed the size limit or do not
// reproduce themselves (write, read, write is byte-identical).
func encodeRecord(c *govern.Change, name string) ([]byte, *govern.Change, []govern.Finding, error) {
	jsonForm := strings.HasSuffix(name, ".json")
	data, err := MarshalChange(c, jsonForm)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(data) > MaxChange {
		return nil, nil, []govern.Finding{{Code: CodeFileTooLarge, Ref: "change"}}, nil
	}
	if !jsonForm && len(data) > MaxDocument {
		return nil, nil, []govern.Finding{{Code: CodeTooLargeForYAML, Ref: "change"}}, nil
	}
	ld := &loader{}
	m, err := ld.decodeChange(name, data)
	if err != nil {
		return nil, nil, nil, err
	}
	if m == nil {
		// The YAML size and parser-event limits belong to D3 (internal/structural) and are not raised for
		// one document kind: the record outgrew them and continues as change.json (change convert).
		for _, f := range ld.findings {
			if !jsonForm && (f.Code == "D3-EVENTS" || f.Code == "D3-SIZE") {
				return nil, nil, []govern.Finding{{Code: CodeTooLargeForYAML, Ref: "change"}}, nil
			}
		}
		return nil, nil, sortFindings(ld.findings), nil
	}
	back := mapChange(m)
	again, err := MarshalChange(back, jsonForm)
	if err != nil {
		return nil, nil, nil, err
	}
	// The record read back must also be the record given: encoding/json writes invalid UTF-8 as U+FFFD,
	// which reproduces itself but is another value. The YAML rendering quotes every string injectively.
	if !bytes.Equal(data, again) || recordOf(c).yaml() != recordOf(back).yaml() {
		return nil, nil, []govern.Finding{{Code: CodeRecordInvalid, Ref: "change"}}, nil
	}
	return data, back, nil, nil
}

// changeWrite is the write of the loaded change file with new bytes.
func changeWrite(t Target, l *Loaded, data []byte, effect string) Write {
	return Write{Path: t.changeRel() + "/" + l.changeFile, Effect: effect, Data: data, repo: t.Repo, old: l.changeBytes, existed: true}
}

// canonicalNotes is the one note a write of an existing change file carries when the file was not in
// canonical form (a hand edit: comments, key order, layout), which the rewrite discards.
func canonicalNotes(l *Loaded) []string {
	canon, err := MarshalChange(l.Input.Change, strings.HasSuffix(l.changeFile, ".json"))
	if err != nil || bytes.Equal(canon, l.changeBytes) {
		return nil
	}
	return []string{l.changeFile + " was rewritten in canonical form; comments were not kept"}
}

// PlanInit plans `change init`: a new change directory with a valid record whose policy reference (id,
// revision, digest) is taken from the policy file. It refuses when a change file exists already.
func PlanInit(fsys FS, t Target, title, requester string, jsonForm bool) (*Plan, []govern.Finding, error) {
	bad := t.check()
	req, ok := actorArg(requester, false)
	if !ok {
		bad = append(bad, argInvalid("--requester"))
	}
	if len(bad) > 0 {
		return nil, sortFindings(bad), nil
	}
	if fi, err := fsys.Lstat(t.Repo); err != nil || !fi.IsDir() {
		return nil, []govern.Finding{argInvalid("--repo")}, nil
	}
	ld := &loader{fsys: fsys}
	data, pol, err := ld.readDoc("policy", t.policyFile(), "g1-policy-1", MaxDocument)
	if err != nil {
		return nil, nil, err
	}
	if pol == nil {
		return nil, sortFindings(ld.findings), nil
	}
	for _, ext := range []string{".yaml", ".yml", ".json"} {
		_, err := fsys.ReadFileBeneath(t.Repo, t.changeRel()+"/"+changeFileStem+ext, MaxChange)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err == nil, errors.Is(err, ErrTooLarge):
			return nil, []govern.Finding{{Code: CodeRecordExists, Ref: "change"}}, nil
		default:
			return nil, []govern.Finding{{Code: CodePathUnsafe, Ref: "change"}}, nil
		}
	}
	c := &govern.Change{SchemaVersion: "g1-change-1", ChangeID: t.ChangeID, Title: title, Requester: req,
		Policy: govern.PolicyRef{PolicyID: str(pol, "policyId"), Revision: i64(pol, "revision"), SHA256: sha(data)}}
	name := changeFileStem + ".yaml"
	if jsonForm {
		name = changeFileStem + ".json"
	}
	out, _, rfs, err := encodeRecord(c, name)
	if err != nil || len(rfs) > 0 {
		return nil, rfs, err
	}
	return &Plan{Writes: []Write{{Path: t.changeRel() + "/" + name, Effect: "created", Data: out, repo: t.Repo}}}, nil, nil
}

// EventArgs are the event fields of `change claim|submit|handoff|release|return|reopen`.
type EventArgs struct {
	Type, Stage, Actor, To, Target, Reason, Deliverable string
	Sources                                             []string
	Escalate                                            bool
}

// PlanEvent plans one lifecycle event: built and checked exactly as `gate event` does (same legality
// check and findings), then appended to the record. A submit also creates or replaces the stage entry
// so that it matches the event: producer = actor, deliverable = path and the digest of its bytes,
// sources = the --source values, escalate = --escalate, createdAt = the event time.
func PlanEvent(fsys FS, t Target, a EventArgs) (*Plan, []govern.Finding, error) {
	var fs []govern.Finding
	actor, ok := actorArg(a.Actor, true)
	if !ok {
		fs = append(fs, argInvalid("--actor"))
	}
	var to govern.Actor
	if a.To != "" {
		if to, ok = actorArg(a.To, true); !ok {
			fs = append(fs, argInvalid("--to"))
		}
	}
	sources := []govern.SourceCitation{}
	for _, s := range a.Sources {
		c, ok := sourceArg(fsys, s)
		if !ok {
			fs = append(fs, argInvalid("--source"))
			break
		}
		sources = append(sources, c)
	}
	if fs = append(fs, t.check()...); len(fs) > 0 {
		return nil, sortFindings(fs), nil
	}
	l, lfs, err := t.load(fsys)
	if err != nil || len(lfs) > 0 {
		return nil, lfs, err
	}
	er := map[string]any{"schemaVersion": "g1-event-request-1", "request": "-", "type": a.Type, "stage": a.Stage,
		"actor": actorMap(actor), "at": t.At}
	if a.To != "" {
		er["to"] = actorMap(to)
	}
	for k, v := range map[string]string{"target": a.Target, "reason": a.Reason, "deliverable": a.Deliverable} {
		if v != "" {
			er[k] = v
		}
	}
	ld := &loader{fsys: fsys}
	if ok, err := ld.validate("event-request", "g1-event-request-1", er); err != nil || !ok {
		return nil, sortFindings(ld.findings), err
	}
	doc, efs, err := proposeEvent(er, l, fsys)
	if err != nil || len(efs) > 0 {
		return nil, efs, err
	}
	ev := mapEvent(eventMap(doc))
	c := copyChange(l.Input.Change)
	c.Events = append(c.Events, ev)
	if ev.Type == govern.EventSubmit {
		entry := govern.ChangeStage{Stage: ev.Stage, Producer: actor, Deliverable: govern.Deliverable{Path: a.Deliverable, SHA256: ev.DeliverableSHA256},
			Sources: sources, Escalate: a.Escalate, CreatedAt: ev.At}
		replaced := false
		for i, st := range c.Stages {
			if st.Stage == ev.Stage {
				if entry.Deliverable.Path == "" {
					entry.Deliverable.Path = st.Deliverable.Path
				}
				c.Stages[i], replaced = entry, true
			}
		}
		if !replaced {
			c.Stages = append(c.Stages, entry)
		}
	}
	data, back, rfs, err := encodeRecord(c, l.changeFile)
	if err != nil || len(rfs) > 0 {
		return nil, rfs, err
	}
	// The record as it will be read back must replay legally with the new event as its last one.
	in := l.Input
	prior := copyChange(back)
	prior.Events = prior.Events[:len(prior.Events)-1]
	in.Change = prior
	if ev.Type == govern.EventSubmit {
		in.Deliverables = map[string]govern.FileState{}
		for k, v := range l.Input.Deliverables {
			in.Deliverables[k] = v
		}
		in.Deliverables[ev.Stage] = govern.FileState{Exists: true, SHA256: ev.DeliverableSHA256}
	}
	if rfs := govern.CheckNextEvent(in, back.Events[len(back.Events)-1]); len(rfs) > 0 {
		return nil, rfs, nil
	}
	effect := fmt.Sprintf("event %d %s %s", ev.Seq, ev.Type, ev.Stage)
	switch {
	case ev.Type == govern.EventReturn:
		effect += ", target " + ev.Target
	case ev.Type == govern.EventHandoff && ev.To != nil:
		effect += ", to " + ev.To.Kind + ":" + ev.To.ID
	}
	return &Plan{Writes: []Write{changeWrite(t, l, data, effect)}, Event: doc, Notes: canonicalNotes(l)}, nil, nil
}

// eventMap is the g1-change-1 JSON-model form of an event document.
func eventMap(d *EventDoc) map[string]any {
	m := map[string]any{"seq": d.Seq, "type": d.Type, "stage": d.Stage, "actor": actorMap(govern.Actor(d.Actor)), "at": d.At, "prev": d.Prev}
	if d.To != nil {
		m["to"] = actorMap(govern.Actor(*d.To))
	}
	for k, v := range map[string]string{"target": d.Target, "reason": d.Reason, "deliverableSha256": d.DeliverableSHA256} {
		if v != "" {
			m[k] = v
		}
	}
	return m
}

// planDecisions writes c (the loaded record with its decision log edited) back.
func planDecisions(t Target, l *Loaded, c *govern.Change, effect string) (*Plan, []govern.Finding, error) {
	data, _, rfs, err := encodeRecord(c, l.changeFile)
	if err != nil || len(rfs) > 0 {
		return nil, rfs, err
	}
	return &Plan{Writes: []Write{changeWrite(t, l, data, effect)}, Notes: canonicalNotes(l)}, nil, nil
}

// PlanDecisionAdd plans `change decision add`: a new decision with status open (accepted for the kind
// decision, the only status §2.2 allows it). Without --id the id is the first free d<n>.
func PlanDecisionAdd(fsys FS, t Target, kind, stage, text, id string) (*Plan, []govern.Finding, error) {
	var fs []govern.Finding
	status := map[string]string{"blocking-question": "open", "assumption": "open", "decision": "accepted"}[kind]
	if status == "" {
		fs = append(fs, argInvalid("--kind"))
	}
	if id != "" && !idPattern.MatchString(id) {
		fs = append(fs, argInvalid("--id"))
	}
	if fs = append(fs, t.check()...); len(fs) > 0 {
		return nil, sortFindings(fs), nil
	}
	l, lfs, err := t.load(fsys)
	if err != nil || len(lfs) > 0 {
		return nil, lfs, err
	}
	known := false
	for _, s := range l.Input.Policy.Stages {
		known = known || s.ID == stage
	}
	if !known {
		return nil, []govern.Finding{{Code: govern.CodeDecStageUnknown, Path: "--stage"}}, nil
	}
	c := copyChange(l.Input.Change)
	used := map[string]bool{}
	for _, d := range c.Decisions {
		used[d.ID] = true
	}
	if used[id] {
		return nil, []govern.Finding{{Code: CodeDecisionExists, Path: "--id"}}, nil
	}
	for n := len(c.Decisions) + 1; id == ""; n++ {
		if cand := fmt.Sprintf("d%d", n); !used[cand] {
			id = cand
		}
	}
	c.Decisions = append(c.Decisions, govern.Decision{ID: id, Kind: kind, Stage: stage, Text: text, Status: status})
	return planDecisions(t, l, c, fmt.Sprintf("decision %s added (%s, %s)", id, kind, status))
}

// PlanDecisionResolve plans `change decision resolve`: a blocking question becomes answered; an
// assumption becomes accepted or rejected (--status, required); a decision of kind decision is already
// accepted and cannot be resolved. resolvedBy and resolution are recorded; an earlier resolution is
// replaced (an approval bound to the decisions then becomes stale, §2.2).
func PlanDecisionResolve(fsys FS, t Target, id, resolution, by, status string) (*Plan, []govern.Finding, error) {
	fs := t.check()
	resolver, ok := actorArg(by, false)
	if !ok {
		fs = append(fs, argInvalid("--by"))
	}
	if len(fs) > 0 {
		return nil, sortFindings(fs), nil
	}
	l, lfs, err := t.load(fsys)
	if err != nil || len(lfs) > 0 {
		return nil, lfs, err
	}
	c := copyChange(l.Input.Change)
	for i, d := range c.Decisions {
		if d.ID != id {
			continue
		}
		switch {
		case d.Kind == "blocking-question" && (status == "" || status == "answered"):
			status = "answered"
		case d.Kind == "assumption" && (status == "accepted" || status == "rejected"):
		default:
			return nil, []govern.Finding{{Code: CodeDecisionStatus, Path: "--status"}}, nil
		}
		c.Decisions[i].Status, c.Decisions[i].Resolution, c.Decisions[i].ResolvedBy = status, resolution, &resolver
		return planDecisions(t, l, c, fmt.Sprintf("decision %s %s", id, status))
	}
	return nil, []govern.Finding{{Code: CodeDecisionUnknown, Path: "--id"}}, nil
}

// PlanConvert plans `change convert --format json`: the record of change.yaml or change.yml is written,
// in canonical form, as change.json and the YAML file is removed (only while its bytes are still the
// ones converted). One way: a change.json is never converted back, because a record that outgrew the
// YAML limits of D3 would not fit again. The record's content, and so every digest bound to its
// decisions, events and stages, is unchanged; only the change file's name and bytes change.
func PlanConvert(fsys FS, t Target, format string) (*Plan, []govern.Finding, error) {
	fs := t.check()
	if format != "json" {
		fs = append(fs, argInvalid("--format"))
	}
	if len(fs) > 0 {
		return nil, sortFindings(fs), nil
	}
	l, lfs, err := t.load(fsys)
	if err == nil && len(lfs) == 1 && lfs[0].Code == CodeChangeAmbiguous {
		return resumeConvert(fsys, t, lfs)
	}
	if err != nil || len(lfs) > 0 {
		return nil, lfs, err
	}
	if strings.HasSuffix(l.changeFile, ".json") {
		return nil, []govern.Finding{argInvalid("--format")}, nil
	}
	name := changeFileStem + ".json"
	data, _, rfs, err := encodeRecord(l.Input.Change, name)
	if err != nil || len(rfs) > 0 {
		return nil, rfs, err
	}
	dir := t.changeRel() + "/"
	replacement := Write{Path: dir + name, Effect: "converted from " + l.changeFile, Data: data, repo: t.Repo}
	p := &Plan{Writes: []Write{
		replacement,
		conversionRemoval(t, l.changeFile, l.changeBytes, replacement),
	}}
	if canonicalNotes(l) != nil {
		p.Notes = []string{l.changeFile + " was not in canonical form; its comments and layout were not kept"}
	}
	return p, nil, nil
}

func conversionRemoval(t Target, yamlName string, yamlBytes []byte, replacement Write) Write {
	return Write{Path: t.changeRel() + "/" + yamlName, Effect: "replaced by change.json",
		Remove: true, repo: t.Repo, old: yamlBytes, existed: true, replacement: &replacement}
}

// resumeConvert accepts only the exact JSON bytes the converter would have written
// from the single YAML record. Normal verification still refuses duplicate records.
func resumeConvert(fsys FS, t Target, ambiguous []govern.Finding) (*Plan, []govern.Finding, error) {
	dir := t.ChangeDirForHint()
	j, err := fsys.ReadFileBeneath(dir, "change.json", MaxChange)
	if err != nil {
		return nil, ambiguous, nil
	}
	var yamlName string
	var yamlBytes []byte
	for _, name := range []string{"change.yaml", "change.yml"} {
		b, err := fsys.ReadFileBeneath(dir, name, MaxChange)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || yamlName != "" {
			return nil, ambiguous, nil
		}
		yamlName, yamlBytes = name, b
	}
	if yamlName == "" {
		return nil, ambiguous, nil
	}
	l := &loader{fsys: fsys}
	doc, err := l.decodeChange(yamlName, yamlBytes)
	if err != nil || doc == nil {
		return nil, ambiguous, err
	}
	change := mapChange(doc)
	if change.ChangeID != t.ChangeID {
		return nil, ambiguous, nil
	}
	canonical, _, fs, err := encodeRecord(change, "change.json")
	if err != nil || len(fs) != 0 || !bytes.Equal(j, canonical) {
		return nil, ambiguous, err
	}
	replacement := Write{Path: t.changeRel() + "/change.json", Data: j}
	return &Plan{Writes: []Write{conversionRemoval(t, yamlName, yamlBytes, replacement)}}, nil, nil
}

// PlanRepin plans `change repin`: the record's policy reference (policyId, revision, sha256) is set to
// the policy file the target reads, after a policy change merged into the target branch (§2.3: an
// approval binds the policy digest, so every approval signed under the previous policy is stale and must
// be signed again; the notes name them). It refuses when the record already pins that policy.
func PlanRepin(fsys FS, t Target) (*Plan, []govern.Finding, error) {
	if fs := t.check(); len(fs) > 0 {
		return nil, sortFindings(fs), nil
	}
	l, lfs, err := t.load(fsys)
	if err != nil || len(lfs) > 0 {
		return nil, lfs, err
	}
	pol := l.Input.Policy
	ref := govern.PolicyRef{PolicyID: pol.PolicyID, Revision: pol.Revision, SHA256: l.Input.PolicyDigest}
	c := copyChange(l.Input.Change)
	if c.Policy == ref {
		return nil, []govern.Finding{{Code: CodePolicyCurrent, Ref: "change"}}, nil
	}
	old := c.Policy
	c.Policy = ref
	data, _, rfs, err := encodeRecord(c, l.changeFile)
	if err != nil || len(rfs) > 0 {
		return nil, rfs, err
	}
	effect := fmt.Sprintf("policy %s revision %d sha256 %s, was %s revision %d sha256 %s", ref.PolicyID, ref.Revision, ref.SHA256,
		old.PolicyID, old.Revision, old.SHA256)
	p := &Plan{Writes: []Write{changeWrite(t, l, data, effect)}, Notes: canonicalNotes(l)}
	var stale []string
	for _, a := range l.Input.Approvals {
		if a.PolicyDigest != ref.SHA256 {
			stale = append(stale, fmt.Sprintf("approval %s (gate %s, approver %s) binds the previous policy and no longer counts: sign it again", a.Ref, a.GateID, a.ApproverID))
		}
	}
	sort.Strings(stale)
	p.Warnings = stale
	return p, nil, nil
}

// ApproveArgs are the values of `change approve`.
type ApproveArgs struct {
	Gate, Approver, Key, Reason, Decision string
	ValidHours                            int // 0: DefaultValidHours, capped by approvalMaxAgeDays
}

// unboundGate is the refusal of a signature for a gate that has no subject digest. A known gate whose
// subject cannot be computed yet (for example a stage it binds has no submitted entry) is refused with
// that reason (the binding findings of that gate, or the findings that stopped the computation), not as
// an unknown gate; unknown is reported only when nothing else explains the missing digest.
func unboundGate(bind []govern.Finding, unknown govern.Finding) []govern.Finding {
	var own []govern.Finding
	for _, f := range bind {
		if f.GateID == unknown.GateID || f.GateID == "" {
			own = append(own, f)
		}
	}
	if len(own) == 0 {
		own = []govern.Finding{unknown}
	}
	return sortFindings(own)
}

// treeBound reports whether gate binds the content tree (§3): the final gate, risk-override, and the
// gate of a subject: tree stage.
func treeBound(p *govern.Policy, gate string) (known, tree bool) {
	if gate == govern.RiskOverrideGate || p.FinalGate != nil && gate == p.FinalGate.ID {
		return true, true
	}
	for _, s := range p.Stages {
		if s.Gate.ID == gate {
			return true, s.Subject == govern.SubjectTree
		}
	}
	return false, false
}

// PlanApprove plans `change approve`: it computes the gate's subject as `gate subject` does (design
// phase without --subject, merge phase with it), builds the approval brief, signs as `approval sign`
// does with the key file (which must lie outside the repository; its key id is the trusted key of the
// approver whose public half it matches), and writes approvals/<gate>-<approver>.json. No finding, output
// or written byte carries key material.
func PlanApprove(fsys FS, t Target, a ApproveArgs) (*Plan, []govern.Finding, error) {
	if a.Decision == "" {
		a.Decision = authority.DecisionApprove
	}
	l, lfs, err := t.load(fsys)
	if err != nil || len(lfs) > 0 {
		return nil, lfs, err
	}
	refuse := func(f govern.Finding) (*Plan, []govern.Finding, error) { return nil, []govern.Finding{f}, nil }
	if a.Decision != authority.DecisionApprove && a.Decision != authority.DecisionReject {
		return refuse(govern.Finding{Code: CodeSignDecisionInvalid, Path: "--decision"})
	}
	var trusted []authority.Key
	known := false
	for _, ap := range l.Approvers {
		if ap.ID == a.Approver {
			known, trusted = true, ap.Keys
		}
	}
	if !known {
		return refuse(govern.Finding{Code: CodeSignApproverUnknown, Path: "--approver"})
	}
	if ok, tree := treeBound(l.Input.Policy, a.Gate); !ok {
		return refuse(govern.Finding{Code: CodeSignGateUnknown, GateID: a.Gate, Path: "--gate"})
	} else if tree && t.Subject == "" {
		return refuse(govern.Finding{Code: CodeSubjectRequired, GateID: a.Gate, Path: "--subject"})
	}
	digests, bind := govern.SubjectDigests(l.Input)
	subject, ok := digests[a.Gate]
	if !ok {
		return nil, unboundGate(bind, govern.Finding{Code: CodeSignGateUnknown, GateID: a.Gate, Path: "--gate"}), nil
	}
	name := a.Gate + "-" + a.Approver + ".json"
	if !approvalName.MatchString(name) {
		return refuse(govern.Finding{Code: CodeApprovalName, GateID: a.Gate})
	}
	// The key never lives in the repository: refused before it is read.
	ld := &loader{fsys: fsys}
	if _, err := fsys.RealPath(a.Key); err != nil {
		return refuse(govern.Finding{Code: CodeSignKeyUnreadable, Ref: "key"})
	}
	if ld.within(t.Repo, a.Key) {
		return refuse(govern.Finding{Code: CodeKeyInsideRepo, Ref: "key"})
	}
	pemBytes, err := fsys.ReadFile(a.Key, MaxDocument)
	if err != nil {
		return refuse(govern.Finding{Code: CodeSignKeyUnreadable, Ref: "key"})
	}
	priv, err := authority.ParsePrivateKeyPEM(pemBytes)
	if err != nil {
		return refuse(govern.Finding{Code: CodeSignKeyUnreadable, Ref: "key"})
	}
	pub, _ := priv.Public().(ed25519.PublicKey)
	keyID := ""
	for _, k := range trusted {
		if pub.Equal(k.Public) {
			keyID = k.ID
		}
	}
	if keyID == "" {
		return refuse(govern.Finding{Code: CodeSignKeyMismatch, Ref: "key"})
	}
	maxHours := l.Input.Policy.MaxApprovalAgeDays() * 24
	hours := a.ValidHours
	if hours == 0 {
		hours = min(DefaultValidHours, maxHours)
	}
	issued, _ := authority.ParseTime(t.At)
	st := authority.Statement{
		SchemaVersion: authority.SchemaVersion, ChangeID: l.Input.Change.ChangeID, GateID: a.Gate, Decision: a.Decision,
		SubjectDigest: subject, PolicyDigest: l.Input.PolicyDigest, ApproverID: a.Approver, KeyID: keyID,
		IssuedAt: t.At, ExpiresAt: issued.Add(time.Duration(hours) * time.Hour).UTC().Format(time.RFC3339), Reason: a.Reason,
	}
	if hours < 1 {
		return refuse(argInvalid("--valid-hours"))
	}
	if code := st.Check(); code != "" {
		return refuse(govern.Finding{Code: CodeSignStatement, Path: code})
	}
	if authority.WindowTooLong(st, time.Duration(maxHours)*time.Hour) {
		return refuse(govern.Finding{Code: CodeSignStatement, Path: authority.CodeWindowTooLong})
	}
	sig, err := authority.Sign(priv, st)
	if err != nil {
		return refuse(govern.Finding{Code: CodeSignStatement})
	}
	ap := &Approval{
		SchemaVersion: st.SchemaVersion, ChangeID: st.ChangeID, GateID: st.GateID, Decision: st.Decision,
		SubjectDigest: st.SubjectDigest, PolicyDigest: st.PolicyDigest, ApproverID: st.ApproverID, KeyID: st.KeyID,
		IssuedAt: st.IssuedAt, ExpiresAt: st.ExpiresAt, Reason: st.Reason, Signature: base64.StdEncoding.EncodeToString(sig),
	}
	doc, err := ap.Marshal()
	if err != nil {
		return nil, nil, err
	}
	doc = append(doc, '\n')
	// The written file must be what the loader accepts in merge phase.
	if m, code := decodeStrict(doc); code != "" || len(doc) > MaxApprovalFile {
		return refuse(govern.Finding{Code: CodeRecordInvalid, Ref: "approval"})
	} else if ok, err := ld.validate("approval", authority.SchemaVersion, m.(map[string]any)); err != nil || !ok {
		return refuse(govern.Finding{Code: CodeRecordInvalid, Ref: "approval"})
	}
	rel := t.changeRel() + "/" + approvalsSubdir + "/" + name
	old, err := fsys.ReadFileBeneath(t.Repo, rel, MaxChange)
	existed := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return refuse(govern.Finding{Code: CodePathUnsafe, Ref: "approval"})
	}
	effect := fmt.Sprintf("%s of %s by %s", a.Decision, a.Gate, a.Approver)
	if existed {
		effect += ", replacing the earlier file"
	}
	plan := &Plan{Writes: []Write{{Path: rel, Effect: effect, Data: doc, repo: t.Repo, old: old, existed: existed}},
		Approval: ap, GateID: a.Gate, SubjectDigest: subject}
	if s := govern.StatusOf(l.Input); len(s.Result.Gates) > 0 {
		plan.Brief = buildBrief(l.Input, s)
	}
	// An approver who is among the subject's actors (the platform identities behind the change) is
	// never counted (SOD-APPROVER-IS-AUTHOR, §6): say so before the human relies on the file.
	if subj := l.Input.Subject; subj != nil {
		for _, ap := range l.Approvers {
			if ap.ID != a.Approver {
				continue
			}
			for _, actor := range subj.Actors {
				if actor == ap.ID || slices.ContainsFunc(ap.PlatformIDs, func(id string) bool {
					return authority.PlatformIdentityKey(id) == authority.PlatformIdentityKey(actor)
				}) {
					plan.Warnings = append(plan.Warnings, fmt.Sprintf("approver %s is among the subject's actors (%s): this approval will not count (%s)",
						a.Approver, actor, govern.CodeSodApproverIsAuthor))
				}
			}
		}
	}
	return plan, nil, nil
}

// StatusFor is `change status`: `gate status` on a request built in memory from the target.
func StatusFor(fsys FS, t Target) (StatusReport, error) {
	l, fs, err := t.load(fsys)
	if err != nil {
		return StatusReport{}, err
	}
	return statusOf(l, fs), nil
}

// CheckFor is `change check`: `gate check` on a request built in memory from the target.
func CheckFor(fsys FS, t Target) (govern.Result, error) {
	l, fs, err := t.load(fsys)
	if err != nil {
		return govern.Result{}, err
	}
	return checkOf(l, fs), nil
}

// ChangeIDs lists the change ids under <repo>/.ai/changes/: plain directories named like an id that
// hold a change file. `change status` and `change check` use the only one when --change is absent.
func ChangeIDs(fsys FS, repo string) ([]string, error) {
	dir := filepath.Join(repo, ".ai", "changes")
	entries, err := fsys.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for _, e := range entries {
		if !e.IsDir() || !idPattern.MatchString(e.Name()) {
			continue
		}
		for _, ext := range []string{".yaml", ".yml", ".json"} {
			if fi, err := fsys.Lstat(filepath.Join(dir, e.Name(), changeFileStem+ext)); err == nil && fi.Mode().IsRegular() {
				ids = append(ids, e.Name())
				break
			}
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// ChangeIDsByRecency is ChangeIDs ordered by the modification time of each change file, most recent
// first (ties by id). It only orders the candidates a refusal lists; it never selects one.
func ChangeIDsByRecency(fsys FS, repo string) ([]string, error) {
	ids, err := ChangeIDs(fsys, repo)
	if err != nil {
		return nil, err
	}
	mod := map[string]time.Time{}
	for _, id := range ids {
		for _, ext := range []string{".yaml", ".yml", ".json"} {
			if fi, err := fsys.Lstat(filepath.Join(repo, ".ai", "changes", id, changeFileStem+ext)); err == nil {
				mod[id] = fi.ModTime()
				break
			}
		}
	}
	sort.SliceStable(ids, func(i, j int) bool { return mod[ids[i]].After(mod[ids[j]]) })
	return ids, nil
}

// SubjectChangeIDs lists the change ids whose change file the pull request of a subject adds (status A
// of .ai/changes/<id>/change.yaml, change.yml or change.json in changedPaths): by CHG-RECORD-NOT-NEW and
// CHG-FOREIGN-RECORD a pull request adds exactly one. A subject that does not load gives no id.
func SubjectChangeIDs(fsys FS, subject string) []string {
	ld := &loader{fsys: fsys}
	_, doc, err := ld.readDoc("subject", subject, "g1-subject-1", MaxSubject)
	if err != nil || doc == nil {
		return nil
	}
	seen := map[string]bool{}
	ids := []string{}
	for _, cp := range mapSubject(doc).ChangedPaths {
		parts := strings.Split(cp.Path, "/")
		if cp.Status != "A" || len(parts) != 4 || parts[0] != ".ai" || parts[1] != "changes" || !idPattern.MatchString(parts[2]) {
			continue
		}
		switch parts[3] {
		case changeFileStem + ".yaml", changeFileStem + ".yml", changeFileStem + ".json":
			if !seen[parts[2]] {
				seen[parts[2]] = true
				ids = append(ids, parts[2])
			}
		}
	}
	sort.Strings(ids)
	return ids
}

// CRLFWithoutPin lists the governed text files of the target that hold CR LF line endings in this
// checkout (the policy file when it lies in the repository, the change file, the stage deliverables and
// the adapters), when the repository's .gitattributes pins no line endings (no rule with eol= or -text).
// The gate hashes raw bytes, so such a checkout hashes other bytes than an LF checkout in CI. It reads
// nothing beyond the files the target reads and the repository's .gitattributes; it never refuses.
func CRLFWithoutPin(fsys FS, t Target) []string {
	if attrs, err := fsys.ReadFileBeneath(t.Repo, ".gitattributes", MaxDocument); err == nil {
		for _, line := range strings.Split(string(attrs), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") && (strings.Contains(line, "eol=") || strings.Contains(line, "-text")) {
				return nil
			}
		}
	}
	l, fs, err := t.load(fsys)
	if err != nil || len(fs) > 0 || l.Input.Change == nil {
		return nil
	}
	crlf := func(b []byte) bool { return bytes.Contains(b, []byte("\r\n")) }
	var out []string
	if crlf(l.policyBytes) && (&loader{fsys: fsys}).within(t.Repo, t.policyFile()) {
		pp := t.PolicyPath
		if pp == "" {
			pp = DefaultPolicyPath
		}
		out = append(out, pp)
	}
	dir := t.changeRel()
	if crlf(l.changeBytes) {
		out = append(out, dir+"/"+l.changeFile)
	}
	for _, st := range l.Input.Change.Stages {
		if b, err := fsys.ReadFileBeneath(t.Repo, dir+"/"+st.Deliverable.Path, MaxDeliverable); err == nil && crlf(b) {
			out = append(out, dir+"/"+st.Deliverable.Path)
		}
	}
	for _, a := range l.Input.Policy.Adapters {
		if b, err := fsys.ReadFileBeneath(t.Repo, a.Path, MaxDocument); err == nil && crlf(b) {
			out = append(out, a.Path)
		}
	}
	return out
}
