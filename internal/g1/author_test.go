package g1

// The change commands' authoring logic (§8.1): canonical serialization, event and decision planning,
// approvals, and the atomic, concurrency-checked write. Trees come from g1test (change.json records, keys
// derived at run time beneath the test's temporary directory, never inside the repository).

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/barisakdas/aip/internal/g1/g1test"
	"github.com/barisakdas/aip/internal/govern"
)

// emptyTree is the default tree with no stage entry and no event: a change ready to be worked.
func emptyTree(t *testing.T) (*g1test.Tree, Target) {
	t.Helper()
	tr := g1test.New(t)
	tr.Change["stages"] = []any{}
	tr.Change["events"] = []any{}
	tr.Write()
	return tr, Target{Repo: tr.Path("head"), ChangeID: g1test.ChangeID, Policy: tr.Path("head/" + g1test.PolicyRel),
		PolicyPath: g1test.PolicyRel, At: "2026-12-09T09:00:00Z"}
}

func mustPlan(t *testing.T) func(*Plan, []govern.Finding, error) *Plan {
	return func(p *Plan, fs []govern.Finding, err error) *Plan {
		t.Helper()
		if err != nil || len(fs) > 0 || p == nil || len(p.Writes) != 1 {
			t.Fatalf("plan refused: %v %v", fs, err)
		}
		return p
	}
}

func commit(t *testing.T, p *Plan) {
	t.Helper()
	if fs := Commit(OSFS{}, p); len(fs) > 0 {
		t.Fatalf("commit: %v", fs)
	}
}

func TestConvertResumesOnlyWithIdenticalReplacement(t *testing.T) {
	tr, target := emptyTree(t)
	l, findings, err := target.load(OSFS{})
	if err != nil || len(findings) != 0 {
		t.Fatalf("load fixture: %v %v", findings, err)
	}
	yamlBytes, _, findings, err := encodeRecord(l.Input.Change, "change.yaml")
	if err != nil || len(findings) != 0 {
		t.Fatalf("encode fixture: %v %v", findings, err)
	}
	changeDir := tr.ChangeDir()
	yamlPath := filepath.Join(changeDir, "change.yaml")
	jsonPath := filepath.Join(changeDir, "change.json")
	if err := os.Remove(jsonPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(yamlPath, yamlBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	plan, findings, err := PlanConvert(OSFS{}, target, "json")
	if err != nil || len(findings) != 0 || len(plan.Writes) != 2 {
		t.Fatalf("plan conversion: %v %v", findings, err)
	}
	canonical := plan.Writes[0].Data
	// The process stopped after creating JSON and before removing YAML.
	if err := os.WriteFile(jsonPath, canonical, 0o600); err != nil {
		t.Fatal(err)
	}
	retry := mustPlan(t)(PlanConvert(OSFS{}, target, "json"))
	if !retry.Writes[0].Remove || retry.Writes[0].Path != target.changeRel()+"/change.yaml" {
		t.Fatalf("unexpected recovery plan: %+v", retry.Writes)
	}
	if err := os.WriteFile(jsonPath, append(bytes.Clone(canonical), ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	p, findings, err := PlanConvert(OSFS{}, target, "json")
	if err != nil || p != nil || len(findings) != 1 || findings[0].Code != CodeChangeAmbiguous {
		t.Fatalf("divergent records accepted: %+v %v %v", p, findings, err)
	}
	if findings := Commit(OSFS{}, retry); len(findings) != 1 || findings[0].Code != CodeConcurrent {
		t.Fatalf("replacement changed after planning: %v", findings)
	}
	if got, err := os.ReadFile(yamlPath); err != nil || !bytes.Equal(got, yamlBytes) {
		t.Fatalf("original record was removed or changed: %v", err)
	}
	if err := os.WriteFile(jsonPath, canonical, 0o600); err != nil {
		t.Fatal(err)
	}
	commit(t, mustPlan(t)(PlanConvert(OSFS{}, target, "json")))
	if _, err := os.Stat(yamlPath); !os.IsNotExist(err) {
		t.Fatalf("retired YAML still exists or cannot be accessed: %v", err)
	}
	l, findings, err = target.load(OSFS{})
	if err != nil || len(findings) != 0 || l.changeFile != "change.json" {
		t.Fatalf("recovered record was not readable as the sole change: %v %v", findings, err)
	}
}

func refused(t *testing.T, fs []govern.Finding, err error, code, detailOrPath string) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.Code == code && (detailOrPath == "" || f.Detail == detailOrPath || f.Path == detailOrPath) {
			return
		}
	}
	t.Fatalf("want %s %s, got %v", code, detailOrPath, fs)
}

func readChangeFile(t *testing.T, tr *g1test.Tree) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(tr.ChangeDir(), "change.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func at(t Target, s string) Target { t.At = s; return t }

// The record format is owned by the tool: write, read, write is byte-identical in both forms, and a
// hand-written YAML record (with comments, plain scalars) reads to the same model as its canonical form.
func TestCanonicalRoundTrip(t *testing.T) {
	hand := []byte(`# A record written by hand: comments, blank lines, plain and single-quoted scalars, flow lists.
schemaVersion: g1-change-1
changeId: chg-0001

title: 'Add order export'
requester: {kind: human, id: mehmet}
policy:
  sha256: "` + strings.Repeat("a", 64) + `"
  policyId: acme
  revision: 1
declaredRisk: medium
riskOverride: {tier: low, reason: "generated docs only"}
stages:
  - stage: design
    producer: {kind: agent, id: session-1, tool: claude-code}
    deliverable: {path: design.md, sha256: "` + strings.Repeat("b", 64) + `"}
    sources: [{sourceId: arch-std, version: "v1 @ 2026", sha256: "` + strings.Repeat("c", 64) + `"}]
    escalate: true
    createdAt: "2026-12-09T10:00:00Z"
decisions:
  - {id: d1, kind: blocking-question, stage: design, text: "Which format? \"CSV\" or JSON — ünïcode", status: answered,
     resolvedBy: {kind: human, id: mehmet}, resolution: CSV}
events:
  - seq: 1
    type: claim
    stage: design
    actor: {kind: agent, id: session-1, tool: claude-code}
    at: "2026-12-09T09:30:00Z"
    prev: "` + strings.Repeat("0", 64) + `"
`)
	ld := &loader{}
	m, err := ld.decodeChange("change.yaml", hand)
	if err != nil || m == nil {
		t.Fatalf("hand-written record: %v %v", ld.findings, err)
	}
	c := mapChange(m)
	// The committed walkthrough record is written by the commands, so it is already canonical.
	committed, err := os.ReadFile(filepath.Join("..", "..", "examples", "g1-walkthrough", "head", ".ai", "changes", "chg-0042", "change.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if wm, err := (&loader{}).decodeChange("change.yaml", committed); err != nil || wm == nil {
		t.Fatal("walkthrough record does not load")
	} else if again, _ := MarshalChange(mapChange(wm), false); !bytes.Equal(again, committed) {
		t.Fatal("the committed walkthrough record is not in canonical form")
	}
	for _, name := range []string{"change.yaml", "change.json"} {
		data, back, fs, err := encodeRecord(c, name)
		if err != nil || len(fs) > 0 {
			t.Fatalf("%s: %v %v", name, fs, err)
		}
		again, err := MarshalChange(back, strings.HasSuffix(name, ".json"))
		if err != nil || !bytes.Equal(data, again) {
			t.Fatalf("%s: write, read, write differs", name)
		}
		if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) || bytes.Contains(data, []byte("\r")) || !bytes.HasSuffix(data, []byte("\n")) {
			t.Fatalf("%s: not LF, no-BOM text", name)
		}
		if dump(t, back) != dump(t, c) {
			t.Fatalf("%s: model changed by the round trip", name)
		}
	}
	// A value the format cannot carry is refused before anything is written.
	c.Title = strings.Repeat("x", 300)
	if _, _, fs, err := encodeRecord(c, "change.yaml"); err != nil || len(fs) == 0 || fs[0].Code != CodeSchemaInvalid {
		t.Fatalf("over-long title: %v %v", fs, err)
	}
}

func TestInit(t *testing.T) {
	tr, tg := emptyTree(t)
	refusedInit := func(tg Target, requester, code, path string) {
		t.Helper()
		_, fs, err := PlanInit(OSFS{}, tg, "Title", requester, false)
		refused(t, fs, err, code, path)
	}
	refusedInit(tg, "human:mehmet", CodeRecordExists, "")
	bad := tg
	bad.ChangeID = "../escape"
	refusedInit(bad, "human:mehmet", CodeArgInvalid, "--change")
	tg.ChangeID = "chg-0002"
	refusedInit(tg, "robot:x", CodeArgInvalid, "--requester")
	refusedInit(tg, "human:mehmet:tool", CodeArgInvalid, "--requester")
	refusedInit(at(tg, "2026-12-09T09:00:00+01:00"), "human:mehmet", CodeArgInvalid, "--at")
	for _, jsonForm := range []bool{false, true} {
		id := "chg-0003"
		if jsonForm {
			id = "chg-0004"
		}
		tg.ChangeID = id
		p := mustPlan(t)(PlanInit(OSFS{}, tg, "Add order export", "human:mehmet", jsonForm))
		commit(t, p)
		l, fs, err := tg.load(OSFS{})
		if err != nil || len(fs) > 0 || l.Input.Change.Policy.SHA256 != g1test.Digest(tr.PolicyBytes) || l.Input.Change.Policy.Revision != 1 {
			t.Fatalf("init record does not load: %v %v", fs, err)
		}
	}
}

func TestPlanEvents(t *testing.T) {
	tr, tg := emptyTree(t)
	design := "agent:session-1:claude-code"
	refusedEvent := func(tg Target, a EventArgs, code, detailOrPath string) {
		t.Helper()
		before := readChangeFile(t, tr)
		_, fs, err := PlanEvent(OSFS{}, tg, a)
		refused(t, fs, err, code, detailOrPath)
		if !bytes.Equal(before, readChangeFile(t, tr)) {
			t.Fatal("a refused plan wrote the record")
		}
	}
	refusedEvent(tg, EventArgs{Type: "claim", Stage: "implementation", Actor: design}, govern.CodeLifEventInvalid, "dependency:design")
	refusedEvent(tg, EventArgs{Type: "claim", Stage: "design", Actor: "agent"}, CodeArgInvalid, "--actor")
	refusedEvent(tg, EventArgs{Type: "claim", Stage: "design", Actor: design, Deliverable: "design.md"}, govern.CodeLifEventInvalid, govern.DetailFieldForbidden+"deliverable")
	refusedEvent(tg, EventArgs{Type: "claim", Stage: "nowhere", Actor: design}, govern.CodeLifEventInvalid, "stage-unknown")

	commit(t, mustPlan(t)(PlanEvent(OSFS{}, tg, EventArgs{Type: "claim", Stage: "design", Actor: design})))
	tg = at(tg, "2026-12-09T09:10:00Z")
	refusedEvent(tg, EventArgs{Type: "submit", Stage: "design", Actor: design}, govern.CodeLifEventInvalid, govern.DetailFieldRequired+"deliverable")
	refusedEvent(tg, EventArgs{Type: "submit", Stage: "design", Actor: design, Deliverable: "../x.md"}, CodeSchemaInvalid, "/deliverable#pattern")
	refusedEvent(tg, EventArgs{Type: "submit", Stage: "design", Actor: "agent:session-9", Deliverable: "design.md"}, govern.CodeLifEventInvalid, "not-holder")
	refusedEvent(tg, EventArgs{Type: "submit", Stage: "design", Actor: design, Deliverable: "design.md", Sources: []string{"arch-std@v1"}}, CodeArgInvalid, "--source")
	src := "arch-std@v1@" + strings.Repeat("c", 64)
	p := mustPlan(t)(PlanEvent(OSFS{}, tg, EventArgs{Type: "submit", Stage: "design", Actor: design, Deliverable: "design.md", Sources: []string{src}}))
	if p.Event.Seq != 2 || p.Event.DeliverableSHA256 != g1test.Digest([]byte("# Design\n")) || p.Writes[0].Effect != "event 2 submit design" {
		t.Fatalf("submit event %+v %q", p.Event, p.Writes[0].Effect)
	}
	commit(t, p)
	l, fs, err := tg.load(OSFS{})
	if err != nil || len(fs) > 0 {
		t.Fatal(fs, err)
	}
	st := l.Input.Change.Stages
	if len(st) != 1 || st[0].Producer.ID != "session-1" || st[0].Producer.Tool != "claude-code" || st[0].Deliverable.Path != "design.md" ||
		st[0].Deliverable.SHA256 != p.Event.DeliverableSHA256 || st[0].CreatedAt != "2026-12-09T09:10:00Z" || len(st[0].Sources) != 1 || st[0].Escalate {
		t.Fatalf("stage entry %+v", st)
	}
	rep := statusOf(l, nil)
	if !rep.Valid || rep.Stages[0].State != govern.StateSubmitted {
		t.Fatalf("status after submit: %s", dump(t, rep))
	}
	// Rework: reopen, resubmit with escalate; the entry is replaced, not duplicated.
	tg = at(tg, "2026-12-09T09:20:00Z")
	commit(t, mustPlan(t)(PlanEvent(OSFS{}, tg, EventArgs{Type: "reopen", Stage: "design", Actor: design, Reason: "Clarify the format"})))
	commit(t, mustPlan(t)(PlanEvent(OSFS{}, at(tg, "2026-12-09T09:21:00Z"), EventArgs{Type: "claim", Stage: "design", Actor: design})))
	commit(t, mustPlan(t)(PlanEvent(OSFS{}, at(tg, "2026-12-09T09:22:00Z"), EventArgs{Type: "submit", Stage: "design", Actor: design, Sources: []string{src}, Escalate: true})))
	l, _, _ = tg.load(OSFS{})
	if st := l.Input.Change.Stages; len(st) != 1 || !st[0].Escalate || st[0].Deliverable.Path != "design.md" || len(l.Input.Change.Events) != 5 {
		t.Fatalf("resubmitted entry %+v", st)
	}
	refusedEvent(at(tg, "2026-12-09T09:30:00Z"), EventArgs{Type: "release", Stage: "design", Actor: design, Reason: "Stop"}, govern.CodeLifEventInvalid, "state:submitted")
}

func TestPlanDecisions(t *testing.T) {
	tr, tg := emptyTree(t)
	commit(t, mustPlan(t)(PlanDecisionAdd(OSFS{}, tg, "blocking-question", "design", "Which export format?", "")))
	commit(t, mustPlan(t)(PlanDecisionAdd(OSFS{}, tg, "assumption", "design", "Ids hold no comma.", "")))
	p := mustPlan(t)(PlanDecisionAdd(OSFS{}, tg, "decision", "review", "Reviewed by a second team.", "x1"))
	if p.Writes[0].Effect != "decision x1 added (decision, accepted)" {
		t.Fatal(p.Writes[0].Effect)
	}
	commit(t, p)
	for _, c := range []struct {
		kind, stage, id, code, path string
	}{
		{"question", "design", "", CodeArgInvalid, "--kind"},
		{"assumption", "nowhere", "", govern.CodeDecStageUnknown, "--stage"},
		{"assumption", "design", "d1", CodeDecisionExists, "--id"},
		{"assumption", "design", "D1", CodeArgInvalid, "--id"},
	} {
		_, fs, err := PlanDecisionAdd(OSFS{}, tg, c.kind, c.stage, "text", c.id)
		refused(t, fs, err, c.code, c.path)
	}
	for _, c := range []struct {
		id, by, status, code, path string
	}{
		{"d9", "human:mehmet", "", CodeDecisionUnknown, "--id"},
		{"d1", "human:mehmet", "accepted", CodeDecisionStatus, "--status"},
		{"d2", "human:mehmet", "", CodeDecisionStatus, "--status"},
		{"x1", "human:mehmet", "accepted", CodeDecisionStatus, "--status"},
		{"d1", "mehmet", "", CodeArgInvalid, "--by"},
	} {
		_, fs, err := PlanDecisionResolve(OSFS{}, tg, c.id, "CSV", c.by, c.status)
		refused(t, fs, err, c.code, c.path)
	}
	commit(t, mustPlan(t)(PlanDecisionResolve(OSFS{}, tg, "d1", "CSV", "human:mehmet", "")))
	commit(t, mustPlan(t)(PlanDecisionResolve(OSFS{}, tg, "d2", "Confirmed", "human:mehmet", "rejected")))
	l, fs, err := tg.load(OSFS{})
	if err != nil || len(fs) > 0 {
		t.Fatal(fs, err)
	}
	d := l.Input.Change.Decisions
	if len(d) != 3 || d[0].ID != "d1" || d[0].Status != "answered" || d[0].ResolvedBy.ID != "mehmet" || d[1].ID != "d2" || d[1].Status != "rejected" ||
		d[2].Status != "accepted" {
		t.Fatalf("decisions %s", dump(t, d))
	}
	_ = tr
}

// A change file edited between the read and the write is never overwritten: the write is refused and
// the other writer's bytes stay.
func TestConcurrentModificationRefused(t *testing.T) {
	tr, tg := emptyTree(t)
	p := mustPlan(t)(PlanEvent(OSFS{}, tg, EventArgs{Type: "claim", Stage: "design", Actor: "agent:session-1"}))
	other := append(readChangeFile(t, tr), ' ')
	if err := os.WriteFile(filepath.Join(tr.ChangeDir(), "change.json"), other, 0o644); err != nil {
		t.Fatal(err)
	}
	if fs := Commit(OSFS{}, p); len(fs) != 1 || fs[0].Code != CodeConcurrent {
		t.Fatalf("concurrent edit: %v", fs)
	}
	if !bytes.Equal(readChangeFile(t, tr), other) {
		t.Fatal("the other writer's bytes were lost")
	}
	// The same inside the write window (after the temporary file is complete, before the rename).
	tr, tg = emptyTree(t)
	p = mustPlan(t)(PlanEvent(OSFS{}, tg, EventArgs{Type: "claim", Stage: "design", Actor: "agent:session-1"}))
	racer := OSFS{hook: func(step string) error {
		if step == "written" {
			return os.WriteFile(filepath.Join(tr.ChangeDir(), "change.json"), other, 0o644)
		}
		return nil
	}}
	if fs := Commit(racer, p); len(fs) != 1 || fs[0].Code != CodeConcurrent {
		t.Fatalf("race in the write window: %v", fs)
	}
	assertNoTemp(t, tr.ChangeDir())
	// A file that appears before change init writes is not overwritten either.
	err := OSFS{}.ReplaceBeneath(tr.Path("head"), g1test.ChangeRel+"/change.json", nil, false, []byte("{}"))
	if !errors.Is(err, ErrConcurrent) {
		t.Fatalf("create over an existing file: %v", err)
	}
}

func assertNoTemp(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
}

// A write that fails at any step leaves the previous record in place and no temporary file.
func TestWriteFailureLeavesOldFile(t *testing.T) {
	for _, step := range []string{"written", "compared"} {
		tr, tg := emptyTree(t)
		before := readChangeFile(t, tr)
		p := mustPlan(t)(PlanEvent(OSFS{}, tg, EventArgs{Type: "claim", Stage: "design", Actor: "agent:session-1"}))
		failing := OSFS{hook: func(s string) error {
			if s == step {
				return errors.New("injected failure")
			}
			return nil
		}}
		if fs := Commit(failing, p); len(fs) != 1 || fs[0].Code != CodeWriteFailed {
			t.Fatalf("%s: %v", step, fs)
		}
		if !bytes.Equal(before, readChangeFile(t, tr)) {
			t.Fatalf("%s: the record changed", step)
		}
		assertNoTemp(t, tr.ChangeDir())
	}
}

// No write follows a link out of (or within) the repository.
func TestWriteRefusesLinks(t *testing.T) {
	tr, _ := emptyTree(t)
	outside := tr.Path("outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, tr.Path("head/.ai/linked")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := (OSFS{}).MkdirAllBeneath(tr.Path("head"), ".ai/linked/x"); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("mkdir through a link: %v", err)
	}
	if err := (OSFS{}).ReplaceBeneath(tr.Path("head"), ".ai/linked/change.json", nil, false, []byte("{}")); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("write through a link: %v", err)
	}
	if err := (OSFS{}).ReplaceBeneath(tr.Path("head"), "../escape.json", nil, false, []byte("{}")); !errors.Is(err, ErrBadPath) {
		t.Fatalf("escaping path: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "change.json")); err == nil {
		t.Fatal("a file was written through the link")
	}
}

func TestPlanApprove(t *testing.T) {
	tr := g1test.New(t)
	tr.Write()
	tg := Target{Repo: tr.Path("head"), ChangeID: g1test.ChangeID, Policy: tr.Path("head/" + g1test.PolicyRel), PolicyPath: g1test.PolicyRel,
		At: "2026-12-09T11:00:00Z"}
	key := tr.Path(tr.KeyFile("ayse"))
	args := ApproveArgs{Gate: "g-design", Approver: "ayse", Key: key, Reason: "Design matches the agreed scope"}
	refusedApprove := func(tg Target, a ApproveArgs, code, path string) {
		t.Helper()
		_, fs, err := PlanApprove(OSFS{}, tg, a)
		refused(t, fs, err, code, path)
	}
	inside := tr.Path("head/keys/ayse.pem")
	if err := os.MkdirAll(filepath.Dir(inside), 0o755); err != nil {
		t.Fatal(err)
	}
	pemBytes, _ := os.ReadFile(key)
	os.WriteFile(inside, pemBytes, 0o600)
	a := args
	a.Key = inside
	refusedApprove(tg, a, CodeKeyInsideRepo, "")
	a = args
	a.Key = tr.Path(tr.KeyFile("burak"))
	refusedApprove(tg, a, CodeSignKeyMismatch, "")
	a = args
	a.Key = tr.Path("keys/missing.pem")
	refusedApprove(tg, a, CodeSignKeyUnreadable, "")
	a = args
	a.Gate = "g-final"
	refusedApprove(tg, a, CodeSubjectRequired, "--subject")
	a.Gate = "g-nowhere"
	refusedApprove(tg, a, CodeSignGateUnknown, "--gate")
	a = args
	a.Approver = "mallory"
	refusedApprove(tg, a, CodeSignApproverUnknown, "--approver")
	a = args
	a.Decision = "maybe"
	refusedApprove(tg, a, CodeSignDecisionInvalid, "--decision")
	a = args
	a.ValidHours = 31 * 24
	refusedApprove(tg, a, CodeSignStatement, "AUTH-WINDOW-TOO-LONG")

	p := mustPlan(t)(PlanApprove(OSFS{}, tg, args))
	if p.Writes[0].Path != g1test.ChangeRel+"/approvals/g-design-ayse.json" || p.Brief == nil || p.Approval.KeyID != "k1" ||
		p.Approval.ExpiresAt != "2026-12-16T11:00:00Z" || bytes.Contains(p.Writes[0].Data, []byte("PRIVATE")) {
		t.Fatalf("approval plan %+v", p.Writes[0])
	}
	commit(t, p)
	// A tree-bound gate in merge phase: the trusted policy outside the repository, the supplied subject.
	merge := tg
	merge.Policy, merge.Subject, merge.Checks = tr.Path("trusted/policy.json"), tr.Path("subject.json"), tr.Path("checks.json")
	a = args
	a.Gate, a.Reason = "g-final", "Read the diff and the decision log"
	commit(t, mustPlan(t)(PlanApprove(OSFS{}, merge, a)))
	a.Gate, a.Approver, a.Key = "g-review", "burak", tr.Path(tr.KeyFile("burak"))
	commit(t, mustPlan(t)(PlanApprove(OSFS{}, merge, a)))
	r := check(t, tr.Path("request.json"))
	requireCodes(t, r)
	// Approving again replaces the earlier file (same name), still guarded against concurrent edits.
	p = mustPlan(t)(PlanApprove(OSFS{}, at(tg, "2026-12-09T11:05:00Z"), args))
	if !strings.HasSuffix(p.Writes[0].Effect, "replacing the earlier file") {
		t.Fatal(p.Writes[0].Effect)
	}
	commit(t, p)
}

func TestStatusAndCheckFor(t *testing.T) {
	tr := g1test.New(t)
	tr.Write()
	tg := Target{Repo: tr.Path("head"), ChangeID: g1test.ChangeID, Policy: tr.Path("trusted/policy.json"), PolicyPath: g1test.PolicyRel,
		Subject: tr.Path("subject.json"), Checks: tr.Path("checks.json"), At: "2026-12-09T12:30:00Z"}
	viaFile, err := Check(tr.Path("request.json"), OSFS{})
	if err != nil {
		t.Fatal(err)
	}
	inMemory, err := CheckFor(OSFS{}, tg)
	if err != nil || dump(t, viaFile) != dump(t, inMemory) {
		t.Fatalf("in-memory request differs from the request file:\n%s\n%s", dump(t, viaFile), dump(t, inMemory))
	}
	rep, err := StatusFor(OSFS{}, tg)
	if err != nil || !rep.Valid {
		t.Fatal(dump(t, rep), err)
	}
	if rep, _ := StatusFor(OSFS{}, at(tg, "yesterday")); rep.Valid || len(rep.Findings) != 1 || rep.Findings[0].Path != "--at" {
		t.Fatal(dump(t, rep))
	}
}

// Suspend a real replacement after comparison. Age the lock beyond the
// retired timestamp lease without relying on scheduling or a long sleep.
func TestPausedWriterAndRetry(t *testing.T) {
	tr, target := emptyTree(t)
	before := readChangeFile(t, tr)
	paused, resume := make(chan struct{}), make(chan struct{})
	done := make(chan []govern.Finding, 1)
	store := OSFS{hook: func(step string) error {
		if step == "compared" {
			close(paused)
			<-resume
		}
		return nil
	}}
	unlock, fs := LockChange(store, target, false)
	if len(fs) != 0 {
		t.Fatal(fs)
	}
	first := mustPlan(t)(PlanDecisionAdd(store, target, "assumption", "design", "First writer.", "first"))
	go func() {
		result := Commit(store, first)
		unlock()
		done <- result
	}()
	select {
	case <-paused:
	case result := <-done:
		t.Fatalf("did not pause: %v", result)
	case <-time.After(10 * time.Second):
		close(resume)
		t.Fatal("writer never reached compare")
	}
	func() {
		defer close(resume)
		old := time.Now().Add(-24 * time.Hour)
		if err := os.Chtimes(filepath.Join(tr.ChangeDir(), LockFile), old, old); err != nil {
			t.Fatal(err)
		}
		other, findings := LockChange(OSFS{}, target, false)
		other() // LockChange always returns a release function, even on refusal.
		refused(t, findings, nil, CodeLocked, "")
		if !bytes.Equal(before, readChangeFile(t, tr)) {
			t.Fatal("record changed while suspended")
		}
	}()
	if result := <-done; len(result) != 0 {
		t.Fatal(result)
	}
	release, findings := LockChange(OSFS{}, target, false)
	if len(findings) != 0 {
		t.Fatal(findings)
	}
	defer release()
	commit(t, mustPlan(t)(PlanDecisionAdd(OSFS{}, target, "assumption", "design", "Retry writer.", "second")))
	after := readChangeFile(t, tr)
	for _, value := range []string{"First writer.", "Retry writer."} {
		if bytes.Count(after, []byte(value)) != 1 {
			t.Fatal("lost or duplicated decision", value)
		}
	}
}
