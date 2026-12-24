//go:build !aip_verifier_only

package e2e

// The walkthrough steps that write the record or sign with `aip change` (excluded from the verifier-only
// build, which refuses those writes with CHG-AUTHORING-DISABLED).

import (
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWalkthroughReachesPass replays the README on a temporary copy: put a throwaway public key in
// the trusted policy, update the two digest references, sign the four human gates, check.
func TestWalkthroughReachesPass(t *testing.T) {
	dir := t.TempDir()
	err := filepath.WalkDir(walkthrough, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(walkthrough, p)
		if e.IsDir() {
			return os.MkdirAll(filepath.Join(dir, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	edit := func(rel string, f func(string) string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(f(string(b))), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := digest(readExample(t, "trusted/.ai/standards/aip-governance.yaml"))
	var keyed string
	edit("trusted/.ai/standards/aip-governance.yaml", func(s string) string {
		keyed = mustReplace(t, s, placeholderKey, `publicKey: "`+pub64("walkthrough-approver-one")+`"`)
		return keyed
	})
	edit("head/.ai/standards/aip-governance.yaml", func(string) string { return keyed })
	for _, rel := range []string{"head/.ai/changes/chg-0042/change.yaml", "head/.github/copilot-instructions.md"} {
		edit(rel, func(s string) string { return strings.ReplaceAll(s, old, digest(keyed)) })
	}
	// The README's lifecycle steps: status is valid; a claim of the submitted review is refused at
	// position 13 (detail state:submitted); a reopen by its last submitter is legal and printed, not written.
	// Status says why the verdict is blocked and lists every human gate short of approvals.
	if code, out, _ := runCLI("gate", "status", filepath.Join(dir, "request.json")); code != 0 || !strings.HasPrefix(out, "aip gate status: valid\n") ||
		!strings.Contains(out, "\nresult: blocked\nblocked-by GATE-APPROVALS-MISSING STG-DEPENDENCY-BLOCKED\nstage analysis ") ||
		!strings.Contains(out, "\nresume approvals g-analysis 0/1\nresume approvals g-design 0/1\nresume approvals g-review 0/1\nresume approvals g-final 0/1\n") ||
		!strings.Contains(out, "\nstage design submitted stale=false returns=0 last=4@2026-12-09T09:20:00Z gate=g-design status=blocked order=violated\n") {
		t.Fatalf("gate status: %d\n%s", code, out)
	}
	// The README's step 5 signs with `change approve`: deliverable gates in design phase, tree-bound gates
	// with the CI's subject and the trusted policy. The key lies outside head/ (the repository).
	approve := func(gate string, tree bool) {
		t.Helper()
		args := []string{"change", "approve", "--repo", filepath.Join(dir, "head"), "--change", "chg-0042", "--gate", gate,
			"--approver", "approver-one", "--key", filepath.Join(dir, "approver-one.pem"),
			"--reason", "Read the deliverables, the decision log and the diff", "--at", "2026-12-09T12:00:00Z"}
		if tree {
			args = append(args, "--subject", filepath.Join(dir, "subject.json"), "--checks", filepath.Join(dir, "checks.json"),
				"--policy", filepath.Join(dir, "trusted", ".ai", "standards", "aip-governance.yaml"))
		}
		code, out, _ := runCLI(args...)
		if code != 0 || !strings.Contains(out, "\nwrote .ai/changes/chg-0042/approvals/"+gate+"-approver-one.json (approve of "+gate+" by approver-one)\n") ||
			strings.Contains(out, "PRIVATE KEY") {
			t.Fatalf("change approve %s: %d\n%s", gate, code, out)
		}
	}
	ev := func(typ string) (int, string) {
		p := filepath.Join(dir, "event-"+typ+".json")
		doc := `{"schemaVersion":"g1-event-request-1","request":"request.json","type":"` + typ + `","stage":"review",` +
			`"actor":{"kind":"agent","id":"copilot-review-311","tool":"copilot"},"at":"2026-12-09T12:00:00Z","reason":"A missing test"}`
		if typ == "claim" {
			doc = strings.Replace(doc, `,"reason":"A missing test"`, "", 1)
		}
		if err := os.WriteFile(p, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		before := readFile(t, filepath.Join(dir, "head", ".ai", "changes", "chg-0042", "change.yaml"))
		code, out, _ := runCLI("gate", "event", p)
		if readFile(t, filepath.Join(dir, "head", ".ai", "changes", "chg-0042", "change.yaml")) != before {
			t.Fatal("gate event wrote the change file")
		}
		return code, out
	}
	if code, out := ev("claim"); code != 4 || out != "aip gate event: refused\nfinding LIF-EVENT-INVALID ref=13 detail=state:submitted\nlegal: false\n" {
		t.Fatalf("claim of a submitted stage: %d %q", code, out)
	}
	if code, out := ev("reopen"); code != 0 || !strings.HasPrefix(out, "aip gate event: legal\n{\"seq\":13,\"type\":\"reopen\",\"stage\":\"review\",") {
		t.Fatalf("reopen: %d %q", code, out)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key("walkthrough-approver-one"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "approver-one.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	approve("g-analysis", false)
	approve("g-design", false)
	approve("g-review", true)
	approve("g-final", true)
	v := checkRequest(t, filepath.Join(dir, "request.json"))
	wantPass(t, v)
}

// walkthroughCommands are the README's step 2 commands, in order: they write the committed change.yaml.
// Each runs with --repo head --change chg-0042 and the --at time given here (README: leave --at out to
// use the clock; it is fixed here so that the committed bytes are reproducible).
func walkthroughCommands() [][]string {
	const (
		a1   = "agent:claude-session-0042-a:claude-code"
		jira = "jira-work-items@SHOP-118 revision 3@895416d581668ed7e5897b03a5f8c24799ebf9a4383acc272dd24faa689b9ae5"
		conf = "confluence-engineering-standards@Data formats standard version 12@1b979c4607dd189dadcc93110c99b7161b191a8becccb4b4ff7e5d7a7fea01cc"
	)
	work := func(stage, actor, deliverable, claimAt, submitAt string, sources ...string) [][]string {
		submit := []string{"submit", "--stage", stage, "--actor", actor, "--deliverable", deliverable}
		for _, s := range sources {
			submit = append(submit, "--source", s)
		}
		return [][]string{
			{"claim", "--stage", stage, "--actor", actor, "--at", "2026-12-09T" + claimAt + ":00Z"},
			append(submit, "--at", "2026-12-09T"+submitAt+":00Z"),
		}
	}
	cmds := [][]string{
		{"init", "--title", "Export orders as CSV", "--requester", "human:mehmet", "--at", "2026-12-09T08:30:00Z"},
		{"decision", "add", "--kind", "blocking-question", "--stage", "analysis",
			"--text", "Should totals be written in major units (12.50) or minor units (1250)?", "--at", "2026-12-09T08:31:00Z"},
		{"decision", "resolve", "--id", "d1", "--resolution", "Minor units, as stored.", "--by", "human:mehmet", "--at", "2026-12-09T08:35:00Z"},
		{"decision", "add", "--kind", "assumption", "--stage", "design",
			"--text", "Order ids never contain a comma, so no CSV quoting is needed.", "--at", "2026-12-09T08:36:00Z"},
		{"decision", "resolve", "--id", "d2", "--status", "accepted", "--resolution", "Confirmed: ids match ^[A-Z0-9-]+$.",
			"--by", "human:mehmet", "--at", "2026-12-09T08:37:00Z"},
	}
	cmds = append(cmds, work("analysis", a1, "scope-and-impact.md", "08:40", "09:00", jira)...)
	cmds = append(cmds, work("design", a1, "design.md", "09:05", "09:20", conf, jira)...)
	cmds = append(cmds, work("develop", "agent:codex-task-7781:codex", "develop.md", "09:30", "10:05", conf)...)
	cmds = append(cmds, work("review", "agent:copilot-review-311:copilot", "review.md", "10:10", "10:40", conf)...)
	cmds = append(cmds, work("qa", "agent:claude-session-0042-b:claude-code", "qa.md", "10:45", "11:00", jira)...)
	cmds = append(cmds, work("security", "human:ilker", "security.md", "11:05", "11:20", conf)...)
	return cmds
}

// TestWalkthroughCommandsWriteTheRecord replays the README's commands on a copy without change.yaml and
// requires the committed change.yaml byte for byte (-update rewrites it from the commands).
func TestWalkthroughCommandsWriteTheRecord(t *testing.T) {
	head := t.TempDir()
	src := filepath.Join(walkthrough, "head")
	err := filepath.WalkDir(src, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if e.IsDir() {
			return os.MkdirAll(filepath.Join(head, rel), 0o755)
		}
		if filepath.Base(p) == "change.yaml" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(head, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range walkthroughCommands() {
		sub := c[:1]
		if c[0] == "decision" {
			sub = c[:2]
		}
		args := append(append(append([]string{"change"}, sub...), "--repo", head, "--change", "chg-0042"), c[len(sub):]...)
		if code, out, errOut := runCLI(args...); code != 0 || errOut != "" {
			t.Fatalf("%q: exit %d\n%s%s", args, code, out, errOut)
		}
	}
	got := readFile(t, filepath.Join(head, ".ai", "changes", "chg-0042", "change.yaml"))
	committed := filepath.Join(walkthrough, "head", ".ai", "changes", "chg-0042", "change.yaml")
	if *update {
		if err := os.WriteFile(committed, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got != readFile(t, committed) {
		t.Fatalf("the README's commands no longer write the committed change.yaml; got:\n%s", got)
	}
}
