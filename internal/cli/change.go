package cli

// G1 candidate change-record authoring (`aip change ...`, G1 §8.1). The only commands that write a file,
// and only beneath <repo>/.ai/changes/<changeId>/. The planning and checking is done by internal/g1; this
// file maps flags, commits the plan unless --dry-run, and renders. A local pass is never authority.

import (
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/barisakdas/aip/internal/g1"
	"github.com/barisakdas/aip/internal/govern"
)

// changeWrite is one written (or, with --dry-run, planned) file. Content is set only for --dry-run.
type changeWrite struct {
	Path    string  `json:"path"`
	Effect  string  `json:"effect"`
	Content *string `json:"content,omitempty"`
}

// changeData is the result of a writing change command.
type changeData struct {
	Written       bool             `json:"written"`
	DryRun        bool             `json:"dryRun"`
	Writes        []changeWrite    `json:"writes"`
	Event         *g1.EventDoc     `json:"event,omitempty"`
	GateID        string           `json:"gateId,omitempty"`
	SubjectDigest string           `json:"subjectDigest,omitempty"`
	Brief         *g1.Brief        `json:"brief,omitempty"`
	Findings      []govern.Finding `json:"findings"`
	Warnings      []string         `json:"warnings,omitempty"`
	Notes         []string         `json:"notes,omitempty"`
}

func (d *deps) renderChange(in invocation) ([]byte, int, error) {
	sub := strings.TrimPrefix(in.command, "change ")
	get := func(k string) string {
		if v := in.flags[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	_, dry := in.flags["--dry-run"]
	// A value that is not UTF-8 text or holds NUL cannot be recorded or named safely.
	names := make([]string, 0, len(in.flags))
	for name := range in.flags {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, v := range in.flags[name] {
			if !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
				return renderChangeRefusal(in, dry, []govern.Finding{{Code: g1.CodeArgInvalid, Path: name}}, "")
			}
		}
	}
	at := get("--at")
	if at == "" {
		at = d.clock().UTC().Truncate(time.Second).Format(time.RFC3339)
	}
	repo := get("--repo")
	if repo == "" {
		repo = "."
	}
	t := g1.Target{Repo: repo, ChangeID: get("--change"), Policy: get("--policy"), PolicyPath: get("--policy-path"),
		Subject: get("--subject"), Checks: get("--checks"), Attestations: get("--attestations"), At: at, Parents: in.flags["--parent-policy"]}
	switch sub {
	case "status", "check":
		// Read-only: without --change, the only change directory under <repo>/.ai/changes/, or with
		// --subject the one change directory the pull request adds. Never a guess from verdicts.
		if t.ChangeID == "" {
			id, why := d.defaultChange(repo, t.Subject)
			if why != "" {
				return renderError(invocation{json: in.json, why: why, usage: changeUsage[sub]}, "invalid_invocation"), 2, nil
			}
			t.ChangeID = id
		}
		var (
			b    []byte
			code int
			err  error
			fs   []govern.Finding
		)
		if sub == "status" {
			rep, lerr := g1.StatusFor(d.gfs, t)
			if lerr != nil {
				return nil, 1, lerr
			}
			b, code, err = renderGateStatus(in, rep)
			fs = rep.Findings
			// The verdict's own blocking codes that have a hint (as change check prints them).
			if slices.Contains(rep.BlockedBy, govern.CodeChgPolicyStale) && len(rep.Findings) == 0 {
				fs = append(fs, govern.Finding{Code: govern.CodeChgPolicyStale})
			}
		} else {
			r, lerr := g1.CheckFor(d.gfs, t)
			if lerr != nil {
				return nil, 1, lerr
			}
			b, code, err = renderGateCheck(in, r)
			fs = r.Findings
		}
		if err != nil || in.json {
			return b, code, err
		}
		hints := changeHints(t, fs)
		for _, p := range g1.CRLFWithoutPin(d.gfs, t) {
			hints += "notice: " + textSafe(p) + " has CR LF line endings in this checkout and .gitattributes pins no line endings: the CI checkout may hash other bytes and block where this local run passes (templates/g1/gitattributes.example)\n"
		}
		if hints != "" {
			b = append([]byte(strings.TrimSuffix(string(b), g1Trailer)+hints), g1Trailer...)
		}
		return b, code, nil
	}
	// One writer at a time per change: the lock is held from before the record is read until after the
	// rename (or the refusal), so the plan is built from the bytes it replaces (§9.1).
	if !dry {
		if !changeAuthoringEnabled {
			fs := []govern.Finding{{Code: "CHG-AUTHORING-DISABLED", Ref: "change"}}
			return renderChangeRefusal(in, dry, fs, "hint: this verifier build disables change writes\n")
		}
		unlock, lfs := g1.LockChange(d.wfs, t, sub == "init")
		defer unlock()
		if len(lfs) > 0 {
			return renderChangeRefusal(in, dry, lfs, changeHints(t, lfs))
		}
	}
	var (
		plan     *g1.Plan
		findings []govern.Finding
		err      error
	)
	switch sub {
	case "init":
		format := get("--format")
		if format != "" && format != "yaml" && format != "json" {
			return renderChangeRefusal(in, dry, []govern.Finding{{Code: g1.CodeArgInvalid, Path: "--format"}}, "")
		}
		plan, findings, err = g1.PlanInit(d.gfs, t, get("--title"), get("--requester"), format == "json")
	case "claim", "submit", "handoff", "release", "return", "reopen":
		_, escalate := in.flags["--escalate"]
		plan, findings, err = g1.PlanEvent(d.gfs, t, g1.EventArgs{Type: sub, Stage: get("--stage"), Actor: get("--actor"), To: get("--to"),
			Target: get("--target"), Reason: get("--reason"), Deliverable: get("--deliverable"), Sources: in.flags["--source"], Escalate: escalate})
	case "convert":
		plan, findings, err = g1.PlanConvert(d.gfs, t, get("--format"))
	case "repin":
		plan, findings, err = g1.PlanRepin(d.gfs, t)
	case "decision add":
		plan, findings, err = g1.PlanDecisionAdd(d.gfs, t, get("--kind"), get("--stage"), get("--text"), get("--id"))
	case "decision resolve":
		plan, findings, err = g1.PlanDecisionResolve(d.gfs, t, get("--id"), get("--resolution"), get("--by"), get("--status"))
	case "approve":
		hours := 0
		if v := get("--valid-hours"); v != "" {
			n, perr := strconv.Atoi(v)
			if perr != nil || n < 1 || n > 1<<20 {
				return renderChangeRefusal(in, dry, []govern.Finding{{Code: g1.CodeArgInvalid, Path: "--valid-hours"}}, "")
			}
			hours = n
		}
		plan, findings, err = g1.PlanApprove(d.gfs, t, g1.ApproveArgs{Gate: get("--gate"), Approver: get("--approver"), Key: get("--key"),
			Reason: get("--reason"), Decision: get("--decision"), ValidHours: hours})
	default:
		return nil, 1, errInternal
	}
	if err != nil {
		return nil, 1, err
	}
	if len(findings) > 0 {
		return renderChangeRefusal(in, dry, findings, d.refusalHints(t, sub, in.flags, findings)+changeHints(t, findings))
	}
	if plan == nil || len(plan.Writes) == 0 {
		return nil, 1, errInternal
	}
	if !dry {
		if fs := g1.Commit(d.wfs, plan); len(fs) > 0 {
			return renderChangeRefusal(in, dry, fs, changeHints(t, fs))
		}
	}
	return renderChangeDone(in, plan, dry)
}

// defaultChange picks the change of status and check without --change: the only change directory under
// <repo>/.ai/changes/; else, with a subject, the one change directory its pull request adds (a pull
// request adds exactly one: CHG-RECORD-NOT-NEW, CHG-FOREIGN-RECORD). Merged records stay under
// .ai/changes/ as history, so several directories are normal; then --change is required and the
// refusal lists the candidates, most recently modified record first. It returns the id, or why not.
func (d *deps) defaultChange(repo, subject string) (string, string) {
	ids, err := g1.ChangeIDsByRecency(d.gfs, repo)
	if err != nil || len(ids) == 0 {
		return "", "missing --change: no change record under " + textSafe(filepath.Join(repo, ".ai", "changes")) + " (run from the repository root or pass --repo)"
	}
	if len(ids) == 1 {
		return ids[0], ""
	}
	if subject != "" {
		if added := g1.SubjectChangeIDs(d.gfs, subject); len(added) == 1 && slices.Contains(ids, added[0]) {
			return added[0], ""
		}
	}
	quoted := make([]string, len(ids))
	for i, id := range ids {
		quoted[i] = textSafe(id)
	}
	why := "missing --change: several changes exist (most recently modified record first): " + strings.Join(quoted, ", ") +
		"\nhint: pass --change <id>. Merged changes stay under .ai/changes/ as history; the change of a branch is the one change directory its pull request adds"
	if subject != "" {
		why += " (the subject given adds no single change directory)"
	} else {
		why += " (with --subject <subject.json>, status and check select it)"
	}
	return "", why
}

// changeHints are the "hint:" lines that follow the findings of a change command in the text output:
// where a missing file was looked for, and how a flag value must look. Every value goes through textSafe.
func changeHints(t g1.Target, findings []govern.Finding) string {
	var b strings.Builder
	for _, f := range findings {
		switch {
		case f.Code == g1.CodeFileMissing && f.Ref == "policy":
			b.WriteString("hint: no policy file at " + textSafe(t.PolicyFileForHint()) + "; run from the repository root, or pass --repo or --policy\n")
		case f.Code == g1.CodeFileMissing && f.Ref == "change":
			b.WriteString("hint: no change file (change.yaml, change.yml or change.json) in " + textSafe(t.ChangeDirForHint()) +
				"; run from the repository root, or pass --repo; aip change init creates it\n")
		case f.Code == g1.CodeArgInvalid && f.Path == "--by":
			b.WriteString("hint: --by takes kind:id with kind human or agent and no tool (a decision resolver carries no tool)\n")
		case f.Code == g1.CodeLocked:
			b.WriteString("hint: another aip change command is writing this change (lock file " + g1.LockFile + "); run the command again\n")
		case f.Code == g1.CodeConcurrent:
			b.WriteString("hint: the change file changed while this command ran; run the command again\n")
		case f.Code == govern.CodeChgPolicyStale:
			b.WriteString("hint: the record pins another policy than the policy file read (--policy, default <repo>/" + g1.DefaultPolicyPath + "). " +
				"In a pull request that changes the policy, pass --policy <a copy of the target branch policy>. After a policy change merged into the target branch: " +
				"rebase, run aip change repin, then sign every approval again (an approval binds the policy digest)\n")
		case f.Code == g1.CodeTooLargeForYAML:
			b.WriteString("hint: the record no longer fits a YAML change file (D3 limits: 65,536 bytes and 2,048 parser events, about 100 to 120 events and decisions together); " +
				"run aip change convert --change " + textSafe(t.ChangeID) + " --format json once, then repeat this command. change.json holds up to 1 MiB, enough for the lifecycle's 2,000 events\n")
		case f.Code == g1.CodePolicyCurrent:
			b.WriteString("hint: the record already pins the id, revision and digest of the policy file read; nothing to repin\n")
		case f.Code == govern.CodeLifEventInvalid && f.Ref != "":
			b.WriteString("hint: ref=" + textSafe(f.Ref) + " is the position of the offending event in the record's event log (1 = the first event; a refused new event has the position after the last one); detail names the rule it breaks\n")
		case f.Code == "D3-SYNTAX" && f.Ref == "change":
			b.WriteString("hint: the change file is not valid YAML. The line named is where the enclosing mapping or list starts (for example policy: or events:), not always the faulty line: " +
				"look at the lines after it. Events and decisions are list items under events: and decisions: (\"  - seq: ...\"); a manual edit of an event must also keep seq and prev chained, so prefer the change commands\n")
		}
	}
	return b.String()
}

// refusalHints are the hints of a refused writing command that need the record's state or the flag
// values: who holds a stage, the state of a dependency, what a reason or a --source value must be, why a
// gate cannot be signed yet, and what change convert does.
func (d *deps) refusalHints(t g1.Target, sub string, flags map[string][]string, findings []govern.Finding) string {
	get := func(k string) string {
		if v := flags[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	stage := get("--stage")
	var b strings.Builder
	var status *g1.StatusReport
	stageOf := func(id string) *govern.StageStatus {
		if status == nil {
			rep, err := g1.StatusFor(d.gfs, t)
			if err != nil {
				return nil
			}
			status = &rep
		}
		for i := range status.Stages {
			if status.Stages[i].Stage == id {
				return &status.Stages[i]
			}
		}
		return nil
	}
	var unbound []string
	for _, f := range findings {
		switch {
		case f.Code == govern.CodeLifEventInvalid && f.Detail == govern.DetailClaimNotStale:
			if s := stageOf(stage); s != nil && s.Holder != nil {
				b.WriteString("hint: stage " + textSafe(stage) + " is held by " + textSafe(statusActorText(s.Holder)) + "; another actor may take it over only after " +
					textSafe(s.TakeoverAfter) + " (lifecycle.claimTtlHours). Until then: resume under the holder's actor id if you are the same agent role or person, or let the holder record handoff or release\n")
			}
		case f.Code == govern.CodeLifEventInvalid && f.Detail == govern.DetailNotHolder:
			if s := stageOf(stage); s != nil && s.Holder != nil {
				b.WriteString("hint: stage " + textSafe(stage) + " is held by " + textSafe(statusActorText(s.Holder)) + toolText(s.Holder) +
					"; only the holder may record " + textSafe(sub) + ": run it under that actor id, or let the holder hand off or release\n")
			}
		case f.Code == govern.CodeLifEventInvalid && strings.HasPrefix(f.Detail, govern.DetailDependency):
			dep := strings.TrimPrefix(f.Detail, govern.DetailDependency)
			state := "not submitted"
			if s := stageOf(dep); s != nil {
				state = s.State
			}
			b.WriteString("hint: stage " + textSafe(stage) + " depends on stage " + textSafe(dep) + ", which is " + textSafe(state) +
				"; it can be claimed only after " + textSafe(dep) + " is submitted\n")
		case f.Code == govern.CodeLifEventInvalid && f.Detail == govern.DetailReasonRequired:
			b.WriteString("hint: handoff, release, return and reopen need --reason <text> (1 to 500 characters, recorded in the event)\n")
		case f.Code == g1.CodeArgInvalid && f.Path == "--source":
			b.WriteString(d.sourceHint(flags["--source"]))
		case f.Code == g1.CodeArgInvalid && f.Path == "--format" && sub == "convert":
			b.WriteString("hint: change convert takes --format json and converts a change.yaml or change.yml record to change.json once, one way (there is no conversion back); a record that is change.json already is left as it is\n")
		case sub == "approve" && f.GateID == get("--gate") && f.Stage != "" && (f.Code == govern.CodeStgMissing || f.Code == govern.CodeLifStageNotSubmitted):
			unbound = append(unbound, f.Stage)
		}
	}
	if len(unbound) > 0 {
		b.WriteString("hint: gate " + textSafe(get("--gate")) + " cannot be signed yet: its subject binds stage(s) " + textSafe(strings.Join(unbound, ", ")) +
			" with no submitted entry; submit them first (aip change claim and submit), then approve\n")
	}
	return b.String()
}

// toolText is " (tool <tool>)" for an actor with a tool, else "".
func toolText(a *govern.StatusActor) string {
	if a == nil || a.Tool == "" {
		return ""
	}
	return " (tool " + textSafe(a.Tool) + ")"
}

// sourceHint tells a malformed --source value from a file:<path> that cannot be read.
func (d *deps) sourceHint(values []string) string {
	for _, v := range values {
		i, k := strings.Index(v, "@"), strings.LastIndex(v, "@file:")
		if i < 0 || k <= i {
			continue
		}
		p := v[k+len("@file:"):]
		if _, err := d.gfs.ReadFile(p, g1.MaxSourceFile); err != nil {
			return "hint: --source names a file that cannot be read: " + textSafe(p) + " (missing, a link, not a regular file, or larger than 8 MiB). " +
				"The path is resolved against the current directory; in Git Bash write C:/... and not /c/..., because a path inside a flag value is not converted for aip.exe\n"
		}
	}
	return "hint: --source takes sourceId@version@<64 lowercase hex sha256> or sourceId@version@file:<path of a saved copy of what was read>\n"
}

// renderChangeRefusal prints the findings, then the hint lines (changeHints), then "written: false".
func renderChangeRefusal(in invocation, dry bool, findings []govern.Finding, hints string) ([]byte, int, error) {
	var t strings.Builder
	t.WriteString("aip " + in.command + ": refused\n")
	for _, f := range findings {
		t.WriteString(findingLine("finding", f))
	}
	t.WriteString(hints)
	t.WriteString("written: false\n")
	d := diagnosticFor("validation_failed")
	b, err := encode(in, changeData{Written: false, DryRun: dry, Writes: []changeWrite{}, Findings: findings}, &d, t.String())
	return b, 4, err
}

// renderChangeDone prints one line per effect: "wrote <path> (<effect>)", or with --dry-run "would write
// <path> (<effect>)" followed by the complete bytes that would be written. change approve first prints
// the gate's subject digest and the approval brief, so the human sees what they sign.
func renderChangeDone(in invocation, p *g1.Plan, dry bool) ([]byte, int, error) {
	data := changeData{Written: !dry, DryRun: dry, Writes: []changeWrite{}, Event: p.Event, GateID: p.GateID,
		SubjectDigest: p.SubjectDigest, Brief: p.Brief, Findings: []govern.Finding{}, Warnings: p.Warnings, Notes: p.Notes}
	var t strings.Builder
	state := "written"
	if dry {
		state = "dry-run"
	}
	t.WriteString("aip " + in.command + ": " + state + "\n")
	if p.GateID != "" {
		t.WriteString("gate " + textSafe(p.GateID) + " " + textSafe(p.SubjectDigest) + "\n")
	}
	if p.Brief != nil {
		briefLines(&t, p.Brief)
	}
	for _, w := range p.Warnings {
		t.WriteString("warning: " + w + "\n")
	}
	for _, w := range p.Writes {
		cw := changeWrite{Path: w.Path, Effect: w.Effect}
		switch {
		case w.Remove && dry:
			t.WriteString("would remove " + textSafe(w.Path) + " (" + w.Effect + ")\n")
		case w.Remove:
			t.WriteString("removed " + textSafe(w.Path) + " (" + w.Effect + ")\n")
		case dry:
			content := string(w.Data)
			cw.Content = &content
			t.WriteString("would write " + textSafe(w.Path) + " (" + w.Effect + ")\n" + content)
		default:
			t.WriteString("wrote " + textSafe(w.Path) + " (" + w.Effect + ")\n")
		}
		data.Writes = append(data.Writes, cw)
	}
	for _, n := range p.Notes {
		t.WriteString("note: " + n + "\n")
	}
	if p.GateID != "" {
		t.WriteString(g1Trailer)
	}
	b, err := encode(in, data, nil, t.String())
	return b, 0, err
}
