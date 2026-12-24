//go:build aip_verifier_only

package cli

// The verifier-only build (docs/cli/build.md, "Verifier-only preview build"): every writing `aip change`
// subcommand is refused with CHG-AUTHORING-DISABLED (exit 4) before the change record is read, a lock is
// taken or anything is written; --dry-run, approval sign and the read-only commands keep working. The
// tests that need the write path carry the opposite constraint and run in the default build only.

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/g1/g1test"
)

// treeSnapshot is every file and directory beneath root with its bytes: a refused command must leave it
// identical (no record, no lock file, no approval, no temporary file, no new directory).
func treeSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	snap := map[string]string{}
	err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if e.IsDir() {
			snap[rel] = "<dir>"
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		snap[rel] = string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func sameSnapshot(t *testing.T, what string, before, after map[string]string) {
	t.Helper()
	for p, b := range before {
		if a, ok := after[p]; !ok || a != b {
			t.Fatalf("%s: %s changed or was removed", what, p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Fatalf("%s: %s was created", what, p)
		}
	}
}

func TestVerifierRefusesEveryChangeWrite(t *testing.T) {
	tr, common := changeTree(t)
	key := tr.Path(tr.KeyFile("ayse"))
	at := []string{"--at", "2026-12-09T09:00:00Z"}
	writes := []struct {
		name string
		args []string
	}{
		{"init", []string{"--title", "t", "--requester", "human:m"}},
		{"claim", []string{"--stage", "design", "--actor", "agent:a"}},
		{"submit", []string{"--stage", "design", "--actor", "agent:a", "--deliverable", "design.md"}},
		{"handoff", []string{"--stage", "design", "--actor", "agent:a", "--to", "agent:b", "--reason", "r"}},
		{"release", []string{"--stage", "design", "--actor", "agent:a", "--reason", "r"}},
		{"return", []string{"--stage", "review", "--actor", "agent:a", "--target", "design", "--reason", "r"}},
		{"reopen", []string{"--stage", "design", "--actor", "agent:a", "--reason", "r"}},
		{"decision add", []string{"--kind", "assumption", "--stage", "design", "--text", "t"}},
		{"decision resolve", []string{"--id", "d1", "--resolution", "r", "--by", "human:m"}},
		{"approve", []string{"--gate", "g-design", "--approver", "ayse", "--key", key, "--reason", "r"}},
		{"repin", nil},
		{"convert", []string{"--format", "json"}},
	}
	// Every subcommand of the write set is covered: this list must follow the grammar.
	for sub := range changeRequired {
		found := false
		for _, w := range writes {
			found = found || w.name == sub
		}
		if !found {
			t.Fatalf("writing subcommand %q has no refusal case", sub)
		}
	}
	for _, w := range writes {
		args := append(append(append([]string{"change"}, strings.Fields(w.name)...), w.args...), append(append([]string{}, common...), at...)...)
		before := treeSnapshot(t, tr.Root)
		wantText := "aip change " + w.name + ": refused\nfinding CHG-AUTHORING-DISABLED ref=change\n" +
			"hint: this verifier build disables change writes\nwritten: false\n"

		code, out, errOut := runCLI(t, args...)
		if code != 4 || out != wantText || errOut != "" {
			t.Fatalf("%s text: %d %q %q", w.name, code, out, errOut)
		}
		sameSnapshot(t, w.name+" text", before, treeSnapshot(t, tr.Root))

		code, out, errOut = runCLI(t, append([]string{"--json"}, args...)...)
		e := envelopeOf(t, out)
		var data changeData
		if code != 4 || errOut != "" || e.OK || e.Command != "change "+w.name || e.Error == nil || e.Error.Code != "validation_failed" ||
			json.Unmarshal(e.Data, &data) != nil || data.Written || data.DryRun || len(data.Writes) != 0 ||
			len(data.Findings) != 1 || data.Findings[0].Code != "CHG-AUTHORING-DISABLED" || data.Findings[0].Ref != "change" {
			t.Fatalf("%s json: %d %q %q", w.name, code, out, errOut)
		}
		sameSnapshot(t, w.name+" json", before, treeSnapshot(t, tr.Root))
	}
}

// The refusal comes before the change is read: a change that does not exist is refused the same way and
// no directory is created for it.
func TestVerifierRefusesInitOfANewChange(t *testing.T) {
	tr, common := changeTree(t)
	repo := common[1]
	before := treeSnapshot(t, tr.Root)
	code, out, _ := runCLI(t, "change", "init", "--repo", repo, "--change", "chg-9999", "--title", "t", "--requester", "human:m")
	if code != 4 || !strings.Contains(out, "finding CHG-AUTHORING-DISABLED ref=change\n") || !strings.HasSuffix(out, "written: false\n") {
		t.Fatalf("init: %d %q", code, out)
	}
	sameSnapshot(t, "init of a new change", before, treeSnapshot(t, tr.Root))
	if _, err := os.Stat(filepath.Join(repo, ".ai", "changes", "chg-9999")); !os.IsNotExist(err) {
		t.Fatalf("the change directory was created: %v", err)
	}
}

// --dry-run is not a write: it plans, prints and writes nothing, as documented ("Dry runs still work").
func TestVerifierDryRunStillWorks(t *testing.T) {
	tr, common := changeTree(t)
	before := treeSnapshot(t, tr.Root)
	at := []string{"--at", "2026-12-09T09:00:00Z", "--dry-run"}
	code, out, errOut := runCLI(t, append(append([]string{"change", "claim", "--stage", "design", "--actor", "agent:session-1:claude-code"}, common...), at...)...)
	if code != 0 || errOut != "" || !strings.HasPrefix(out, "aip change claim: dry-run\nwould write .ai/changes/chg-0001/change.json (event 1 claim design)\n") ||
		strings.Contains(out, "CHG-AUTHORING-DISABLED") {
		t.Fatalf("claim dry-run: %d %q %q", code, out, errOut)
	}
	code, out, _ = runCLI(t, append(append([]string{"--json", "change", "decision", "add", "--kind", "assumption", "--stage", "design", "--text", "CSV only"}, common...), at...)...)
	var data changeData
	e := envelopeOf(t, out)
	if code != 0 || !e.OK || e.Command != "change decision add" || json.Unmarshal(e.Data, &data) != nil || data.Written || !data.DryRun || len(data.Writes) != 1 {
		t.Fatalf("decision dry-run: %d %q", code, out)
	}
	sameSnapshot(t, "dry-run", before, treeSnapshot(t, tr.Root))
}

// approval sign is not a change command: the verifier build signs an approval statement and prints it on
// stdout ("signs approval statements for explicit output"); it writes no file.
func TestVerifierApprovalSignStillWorks(t *testing.T) {
	tr := g1test.New(t)
	tr.Write()
	req := tr.SignRequest("g-design", "ayse", "", nil)
	before := treeSnapshot(t, tr.Root)
	code, out, errOut := runCLI(t, "approval", "sign", req)
	if code != 0 || errOut != "" || !strings.HasPrefix(out, `{"schemaVersion":"g1-approval-1"`) || strings.Count(out, "\n") != 1 || strings.Contains(out, "PRIVATE") {
		t.Fatalf("approval sign: %d %q %q", code, out, errOut)
	}
	code, out, _ = runCLI(t, "--json", "approval", "sign", req)
	if e := envelopeOf(t, out); code != 0 || !e.OK || e.Command != "approval sign" {
		t.Fatalf("approval sign json: %d %q", code, out)
	}
	sameSnapshot(t, "approval sign", before, treeSnapshot(t, tr.Root))
}

// The read-only commands work unchanged.
func TestVerifierReadOnlyCommandsStillWork(t *testing.T) {
	tr := g1test.New(t)
	tr.Change["events"] = []any{}
	req := tr.Write()
	ev := eventRequest(tr, "claim", map[string]any{"type": "claim", "stage": "design", "actor": agentActor("session-1"), "at": "2026-12-09T09:00:00Z"})
	before := treeSnapshot(t, tr.Root)
	for _, c := range []struct {
		args []string
		code int
		head string
	}{
		{[]string{"gate", "check", req}, 4, "aip gate check: blocked\n"},
		{[]string{"gate", "subject", req}, 0, "aip gate subject: complete\n"},
		{[]string{"gate", "status", req}, 0, "aip gate status: valid\n"},
		{[]string{"gate", "event", ev}, 0, "aip gate event: legal\n"},
		{[]string{"change", "status", "--repo", tr.Path("head"), "--change", g1test.ChangeID, "--policy", tr.Path("head/" + g1test.PolicyRel),
			"--policy-path", g1test.PolicyRel, "--at", "2026-12-09T09:00:00Z"}, 0, "aip change status: valid\n"},
		{[]string{"change", "check", "--repo", tr.Path("head"), "--change", g1test.ChangeID, "--policy", tr.Path("head/" + g1test.PolicyRel),
			"--policy-path", g1test.PolicyRel, "--at", "2026-12-09T09:00:00Z"}, 4, "aip change check: blocked\n"},
		{[]string{"validate", filepath.Join("testdata", "valid-project-config.yaml")}, 0, "aip validate: valid\n"},
		{[]string{"resume", "check", filepath.Join("testdata", "resume-consistent.json")}, 0, "aip resume check: "},
	} {
		code, out, errOut := runCLI(t, c.args...)
		if code != c.code || errOut != "" || !strings.HasPrefix(out, c.head) || strings.Contains(out, "CHG-AUTHORING-DISABLED") {
			t.Fatalf("%q: %d %q %q", c.args, code, out, errOut)
		}
	}
	sameSnapshot(t, "read-only commands", before, treeSnapshot(t, tr.Root))
}
