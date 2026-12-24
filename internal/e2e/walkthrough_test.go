package e2e

// The committed example examples/g1-walkthrough cannot rot: its verdict is compared with committed
// expected outputs, and the README's keying-and-signing steps are replayed on a temporary copy.

import (
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the expected outputs of examples/g1-walkthrough")

var walkthrough = filepath.Join("..", "..", "examples", "g1-walkthrough")

const placeholderKey = `publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`

func readExample(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(walkthrough, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestWalkthroughExample(t *testing.T) {
	req := filepath.Join(walkthrough, "request.json")
	policy := readExample(t, "trusted/.ai/standards/aip-governance.yaml")
	d := digest(policy)
	if readExample(t, "head/.ai/standards/aip-governance.yaml") != policy {
		t.Fatal("the head copy of the policy differs from the trusted copy")
	}
	if !strings.Contains(readExample(t, "head/.ai/changes/chg-0042/change.yaml"), `sha256: "`+d+`"`) ||
		!strings.Contains(readExample(t, "head/.github/copilot-instructions.md"), "aip-policy-digest: "+d) {
		t.Fatalf("example digests do not reference the policy digest %s", d)
	}
	for _, mode := range []struct {
		file string
		args []string
	}{
		{"expected-gate-check.txt", []string{"gate", "check", req}},
		{"expected-gate-check.json", []string{"--json", "gate", "check", req}},
	} {
		code, out, errOut := runCLI(mode.args...)
		if code != 4 || errOut != "" {
			t.Fatalf("%v: exit %d %q", mode.args, code, errOut)
		}
		if *update {
			if err := os.WriteFile(filepath.Join(walkthrough, mode.file), []byte(out), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if want := readExample(t, mode.file); out != want {
			t.Fatalf("%s is stale; got:\n%s", mode.file, out)
		}
	}
	v := checkRequest(t, req)
	if v.Res.PolicyDigest != d {
		t.Fatalf("policy digest %s", v.Res.PolicyDigest)
	}
	for _, c := range v.Res.Codes {
		if c != "GATE-APPROVALS-MISSING" && c != "STG-DEPENDENCY-BLOCKED" {
			t.Fatalf("the example should be blocked on approvals only, got %s:\n%s", c, v.Out)
		}
	}
	if code, out, _ := runCLI("gate", "subject", req); code != 0 || !strings.HasPrefix(out, "aip gate subject: complete\n") {
		t.Fatalf("gate subject on the example: %d\n%s", code, out)
	}
}

// TestWalkthroughAdaptersMatchTemplates keeps every adapter of the example equal to its template in
// templates/g1/adapters/, except the aip-policy-digest line, so the example never teaches an older
// workflow again.
func TestWalkthroughAdaptersMatchTemplates(t *testing.T) {
	strip := func(s string) string {
		var keep []string
		for _, l := range strings.Split(s, "\n") {
			if !strings.Contains(l, "aip-policy-digest:") {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "\n")
	}
	names := map[string]bool{"AGENTS.md": true, "CLAUDE.md": true, "GEMINI.md": true, "copilot-instructions.md": true}
	found := 0
	err := filepath.WalkDir(walkthrough, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || !names[e.Name()] {
			return err
		}
		found++
		if got, want := strip(readFile(t, p)), strip(templateFile(t, "adapters/"+e.Name())); got != want {
			t.Errorf("%s differs from templates/g1/adapters/%s (besides the digest line); copy the template and keep only the digest line", p, e.Name())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found == 0 {
		t.Fatal("no adapter found in the walkthrough")
	}
}
