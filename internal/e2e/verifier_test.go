//go:build aip_verifier_only

package e2e

// The verifier-only build end to end (docs/cli/build.md): a repository whose change record is written by
// hand (the harness model) is verified, and signed with `approval sign`, exactly as in the default build,
// while every `aip change` command that writes is refused with CHG-AUTHORING-DISABLED and leaves the
// repository untouched. The authoring scenarios (authoring_test.go and others) carry the opposite
// constraint and run in the default and pilot builds only.

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rootSnapshot(t *testing.T, root string) map[string]string {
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

func TestVerifierBuildRefusesAuthoringButVerifiesTheHandWrittenRecord(t *testing.T) {
	r := scenario(t, "medium", agentVariant("claude-code"))
	key := r.path(r.keyFile("approver-one"))
	r.Write()
	head := r.path("head")
	common := []string{"--repo", head, "--change", r.ChangeID, "--at", "2026-12-09T09:00:00Z"}

	attempts := [][]string{
		{"init", "--title", "t", "--requester", "human:m"},
		{"claim", "--stage", "design", "--actor", "agent:a:claude-code"},
		{"submit", "--stage", "design", "--actor", "agent:a:claude-code", "--deliverable", "design.md"},
		{"handoff", "--stage", "design", "--actor", "agent:a", "--to", "agent:b", "--reason", "r"},
		{"release", "--stage", "design", "--actor", "agent:a", "--reason", "r"},
		{"return", "--stage", "review", "--actor", "agent:a", "--target", "design", "--reason", "r"},
		{"reopen", "--stage", "design", "--actor", "agent:a", "--reason", "r"},
		{"decision", "add", "--kind", "assumption", "--stage", "design", "--text", "t"},
		{"decision", "resolve", "--id", "d1", "--resolution", "r", "--by", "human:m"},
		{"approve", "--gate", "g-design", "--approver", "approver-one", "--key", key, "--reason", "r"},
		{"repin"},
		{"convert", "--format", "json"},
	}
	before := rootSnapshot(t, r.Root)
	for _, a := range attempts {
		name := strings.Join(a[:1], " ")
		if a[0] == "decision" {
			name = "decision " + a[1]
		}
		args := append(append([]string{"change"}, a...), common...)
		code, out, errOut := runCLI(args...)
		want := "aip change " + name + ": refused\nfinding CHG-AUTHORING-DISABLED ref=change\nhint: this verifier build disables change writes\nwritten: false\n"
		if code != 4 || out != want || errOut != "" {
			t.Fatalf("change %s: %d %q %q", name, code, out, errOut)
		}
		code, out, errOut = runCLI(append([]string{"--json"}, args...)...)
		e := parseEnvelope(t, out)
		if code != 4 || errOut != "" || e.OK || e.Command != "change "+name || !strings.Contains(string(e.Data), `"written":false`) ||
			!strings.Contains(string(e.Data), `"code":"CHG-AUTHORING-DISABLED"`) {
			t.Fatalf("change %s json: %d %q %q", name, code, out, errOut)
		}
	}
	after := rootSnapshot(t, r.Root)
	if len(after) != len(before) {
		t.Fatalf("the refused commands changed the number of files: %d -> %d", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("the refused commands changed %s", p)
		}
	}

	// The hand-written record verifies as in every build: blocked on approvals, then signed with
	// `approval sign` (stdout is the document), then pass.
	wantBlocked(t, r.Check(), "GATE-APPROVALS-MISSING")
	r.ApprovePlan(plan("medium"))
	wantPass(t, r.Check())

	// The read-only change commands agree with gate check on the same inputs.
	req := r.Write()
	_, viaFile := r.CheckText()
	code, out, _ := runCLI("change", "check", "--repo", head, "--change", r.ChangeID, "--policy", r.path("trusted/"+policyRel),
		"--policy-path", policyRel, "--subject", r.path("subject.json"), "--checks", r.path("checks.json"), "--at", r.Now)
	if code != 0 || out != strings.Replace(viaFile, "aip gate check:", "aip change check:", 1) {
		t.Fatalf("change check differs from gate check (request %s):\n%d %s\n%s", req, code, out, viaFile)
	}
}
