//go:build pilot_git

package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestPilotUpdatedBranch(t *testing.T) {
	runPilotHistory(t, false)
}

func TestPilotImportedAuthorCannotApprove(t *testing.T) {
	runPilotHistory(t, true)
}

// Real Git parents and G1 approvals. The activity, account associations and
// required-check outcomes are fixtures. No remote is configured.
func runPilotHistory(t *testing.T, imported bool) {
	t.Helper()
	r := scenario(t, "medium", agent)
	graph := r.path("graph")
	if err := os.Mkdir(graph, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY"} {
		if os.Getenv(name) != "" {
			t.Fatalf("unexpected Git override %s", name)
		}
	}
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_AUTHOR_NAME", "Fixture")
	t.Setenv("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
	t.Setenv("GIT_COMMITTER_NAME", "Fixture")
	t.Setenv("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", graph}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "--quiet", "--object-format=sha1", "--initial-branch=main")
	if runtime.GOOS == "windows" {
		// Git marks loose objects read-only. Make this temporary graph removable by t.TempDir.
		t.Cleanup(func() {
			err := filepath.WalkDir(filepath.Join(graph, ".git", "objects"), func(path string, d os.DirEntry, err error) error {
				if err != nil || !d.Type().IsRegular() {
					return err
				}
				return os.Chmod(path, 0600)
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	git("config", "--local", "core.autocrlf", "false")
	snapshot := func(files map[string]string, parents ...string) string {
		t.Helper()
		for path, contents := range files {
			r.writeFile("graph/"+path, []byte(contents))
		}
		git("add", "-f", "-A")
		args := []string{"commit-tree", git("write-tree"), "-m", "local fixture"}
		for _, parent := range parents {
			args = append(args, "-p", parent)
		}
		id := git(args...)
		git("update-ref", "HEAD", id)
		return id
	}
	old := snapshot(r.Base)
	events := []map[string]any{}
	push := func(before, after string, actor int) {
		kind := "push"
		if len(events) == 0 {
			kind = "branch_creation"
		}
		events = append(events, map[string]any{
			"ref": "refs/heads/pilot/change", "before": before, "after": after, "activity_type": kind,
			"actor": map[string]any{"id": actor, "type": "User"},
		})
	}
	push(strings.Repeat("0", 40), old, 1)
	bind := func(base, head string, actors ...string) {
		t.Helper()
		r.writeJSON("events.json", events)
		script := filepath.Join("..", "..", "scripts", "g1-hosted-preflight", "fixtures", "pilot-subject.mjs")
		cmd := exec.Command("node", script, r.Root, base, head)
		cmd.Stderr = os.Stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		var subject map[string]any
		if err := json.Unmarshal(out, &subject); err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, a := range subject["actors"].([]any) {
			got = append(got, a.(string))
		}
		if subject["baseCommit"] != base || subject["headCommit"] != head || subject["dirty"] != false ||
			!reflect.DeepEqual(got, actors) {
			t.Fatalf("unexpected Git subject: %s", out)
		}
		// Replace the harness's synthetic subject with the collector-derived Git subject.
		r.MutSubject = func(s map[string]any) {
			clear(s)
			for k, v := range subject {
				s[k] = v
			}
		}
		r.MutChecks = func(checks map[string]any) { checks["headTree"] = subject["headTree"] }
	}
	verify := func() Verdict {
		t.Helper()
		// Evaluate the exact Git checkout, keeping requests and keys outside it.
		r.MutRequest = func(req map[string]any) {
			req["repoRoot"] = "graph"
			req["change"] = "graph/" + r.ChangeDir()
		}
		request := r.Write()
		r.MutRequest = nil
		return checkRequest(t, request)
	}

	if imported {
		// A contributor fast-forwards to another branch's commit. The author
		// never pushes the reviewed ref. The committer is the contributor.
		git("checkout", "-q", "-b", "other", old)
		t.Setenv("GIT_AUTHOR_EMAIL", "approver-one@example.invalid")
		foreign := snapshot(r.HeadFiles(), old)
		t.Setenv("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
		git("checkout", "-q", "-b", "pilot/change", old)
		git("merge", "--ff-only", foreign)
		push(old, foreign, 1)
		bind(old, foreign, "github:approver-one", "github:writer")
		r.ApprovePlan(plan("medium"))
		signed := snapshot(r.HeadFiles(), foreign)
		push(foreign, signed, 1)
		bind(old, signed, "github:approver-one", "github:writer")
		v := verify()
		wantBlocked(t, v, "GATE-APPROVALS-MISSING")
		wantNotice(t, v, "SOD-APPROVER-IS-AUTHOR", "g-analysis")
		if v.gate("g-analysis").Approvals != 0 {
			t.Fatal("imported author's vote was counted")
		}
		t.Logf("imported author: %s, SOD-APPROVER-IS-AUTHOR", v.Res.Result)
		// Counterfactual: the identical signatures pass with only the pusher.
		full := r.MutSubject
		r.MutSubject = func(s map[string]any) {
			full(s)
			s["actors"] = []any{"github:writer"}
		}
		wantPass(t, verify())
		return
	}

	// Original branch passes before the target moves.
	unsigned := snapshot(r.HeadFiles(), old)
	push(old, unsigned, 1)
	bind(old, unsigned, "github:writer")
	r.ApprovePlan(plan("medium"))
	signed := snapshot(r.HeadFiles(), unsigned)
	push(unsigned, signed, 1)
	bind(old, signed, "github:writer")
	wantPass(t, verify())

	// A separate policy update reaches main. Keep the original pin and every signature.
	r.Change["policy"].(map[string]any)["sha256"] = digest(r.Policy)
	r.Policy = mustReplace(t, r.Policy, "\nrevision: 1\n", "\nrevision: 2\n")
	r.Base[policyRel], r.Head[policyRel] = r.Policy, r.Policy
	for _, ad := range adapterFiles {
		body := adapterText(t, ad[0], digest(r.Policy))
		r.Base[ad[1]], r.Head[ad[1]] = body, body
	}
	git("checkout", "--quiet", "--detach", old)
	base := snapshot(r.Base, old)
	updated := snapshot(r.HeadFiles(), signed, base)
	push(signed, updated, 2)
	if git("diff", "--name-only", signed, updated, "--", r.ChangeDir()) != "" {
		t.Fatal("update altered change or approvals")
	}
	bind(base, updated, "github:updater", "github:writer")
	v := verify()
	wantBlocked(t, v, "CHG-POLICY-STALE")
	if v.hasCode("ADP-STALE") {
		t.Fatal("adapters should already match new base")
	}
	t.Logf("updated, original signatures: %s %v", v.Res.Result, v.Res.Codes)

	r.Change["policy"].(map[string]any)["revision"] = 2
	r.Change["policy"].(map[string]any)["sha256"] = digest(r.Policy)
	repinned := snapshot(r.HeadFiles(), updated)
	push(updated, repinned, 1)
	bind(base, repinned, "github:updater", "github:writer")
	v = verify()
	wantBlocked(t, v, "GATE-APPROVALS-MISSING")
	wantNotice(t, v, "AUTH-STALE-POLICY", "g-analysis")
	if v.hasCode("CHG-POLICY-STALE") {
		t.Fatal("pin still stale")
	}
	r.ApprovePlan(plan("medium"))
	fresh := snapshot(r.HeadFiles(), repinned)
	push(repinned, fresh, 1)
	bind(base, fresh, "github:updater", "github:writer")
	v = verify()
	wantPass(t, v)
	t.Logf("new pin, new signatures: %s %v", v.Res.Result, v.Res.Codes)
}
