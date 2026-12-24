package cli

// The change commands (G1 §8.1): grammar, help, exits, envelopes, --dry-run, the clock default, injected
// write failures and the key handling of change approve. Trees come from internal/g1/g1test; keys are
// derived at run time and written only beneath the test's temporary directory, outside head/.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/g1/g1test"
)

func changeTree(t *testing.T) (*g1test.Tree, []string) {
	t.Helper()
	tr := g1test.New(t)
	tr.Change["stages"] = []any{}
	tr.Change["events"] = []any{}
	tr.Write()
	return tr, []string{"--repo", tr.Path("head"), "--change", g1test.ChangeID, "--policy", tr.Path("head/" + g1test.PolicyRel),
		"--policy-path", g1test.PolicyRel}
}

func changeFile(t *testing.T, tr *g1test.Tree) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(tr.ChangeDir(), "change.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestChangeGrammar(t *testing.T) {
	for _, a := range [][]string{{"help", "change"}, {"change", "--help"}, {"change", "claim", "--help"}, {"change", "decision", "add", "--help"}} {
		if code, out, errOut := runCLI(t, a...); code != 0 || out != changeHelp || errOut != "" {
			t.Fatalf("%q: %d %q %q", a, code, out, errOut)
		}
	}
	c := []string{"--change", "chg-1"}
	for _, x := range []struct {
		args []string
		why  string // "" : the generic invalid-invocation text
	}{
		{[]string{"change"}, ""},
		{[]string{"change", "bogus", "--change", "x"}, "unknown change subcommand; "},
		{[]string{"change", "decision", "--change", "x"}, "unknown change subcommand; "},
		{[]string{"change", "decision", "bogus", "--change", "x"}, "unknown change subcommand; "},
		{[]string{"change", "decision"}, "change decision needs a subcommand: add or resolve"},
		{[]string{"change", "claim", "--stage", "s", "--actor", "a:b"}, "missing required flag --change"},
		{append([]string{"change", "claim", "--stage", "s"}, c...), "missing required flag --actor"},
		{[]string{"change", "claim"}, "missing required flag --change, --stage, --actor"},
		{append([]string{"change", "claim", "--stage", "s", "--actor", "a:b", "--bogus", "x"}, c...), "argument 5 after \"change claim\" is not a flag this subcommand accepts"},
		{append([]string{"change", "claim", "--stage", "s", "--stage", "t", "--actor", "a:b"}, c...), "flag --stage is given more than once"},
		{append([]string{"change", "claim", "--stage", "s", "--actor", "a:b", "--source", "x@y@z"}, c...), "argument 5 after"},
		{append([]string{"change", "claim", "--stage", "s", "--actor", "a:b", "--escalate"}, c...), "argument 5 after"},
		{append([]string{"change", "claim", "--stage", "", "--actor", "a:b"}, c...), "flag --stage has an empty value"},
		{append([]string{"change", "claim", "--stage", "s", "--actor"}, c...), "argument 5 after"}, // --actor took "--change" as its value
		{[]string{"change", "claim", "--stage", "s", "--change", "x", "--actor"}, "flag --actor needs a value"},
		{append([]string{"change", "claim", "--stage", "s", "--actor", "a:b", "operand"}, c...), "argument 5 after"},
		{append([]string{"change", "status", "--checks", "c.json"}, c...), "--checks and --attestations need --subject, and --subject needs --checks"},
		{append([]string{"change", "check", "--subject", "s.json"}, c...), "--checks and --attestations need --subject"},
		{append([]string{"change", "status", "--dry-run"}, c...), "change status writes nothing and takes no --dry-run"},
		{append([]string{"change", "approve", "--gate", "g", "--approver", "a", "--key", "k"}, c...), "missing required flag --reason"},
		{[]string{"change", "init", "--change", "x", "--title", "t", "--requester", "human:m", "--", "--dry-run"}, ""}, // flag after --
	} {
		code, out, errOut := runCLI(t, x.args...)
		if code != 2 || out != "" {
			t.Fatalf("%q: %d %q %q", x.args, code, out, errOut)
		}
		if x.why == "" {
			if errOut != gInvalidText {
				t.Fatalf("%q: %q", x.args, errOut)
			}
			continue
		}
		if !strings.HasPrefix(errOut, "aip: invalid_invocation: Invalid invocation.\n"+x.why) || !strings.HasSuffix(errOut, "Run aip help change.\n") {
			t.Fatalf("%q: %q", x.args, errOut)
		}
		if !strings.Contains(x.why, "unknown change subcommand") && !strings.Contains(x.why, "needs a subcommand") && !strings.Contains(errOut, "\nusage: aip change ") {
			t.Fatalf("%q: no usage line: %q", x.args, errOut)
		}
		// The JSON diagnostic keeps its fixed fields.
		if _, jout, jerr := runCLI(t, append([]string{"--json"}, x.args...)...); jout != "" || !strings.Contains(jerr, `"error":{"code":"invalid_invocation","message":"Invalid invocation.","hint":"Run aip help."}`) {
			t.Fatalf("%q json: %q", x.args, jerr)
		}
	}
	// No input token is echoed: an unknown flag is named by its position.
	if _, _, errOut := runCLI(t, append([]string{"change", "claim", "--stage", "s", "--actor", "a:b", "--s3cret"}, c...)...); strings.Contains(errOut, "s3cret") {
		t.Fatalf("token echoed: %q", errOut)
	}
	// The reserved Core commands stay unavailable as top-level commands.
	for _, a := range []string{"claim", "handoff", "status", "next", "transition"} {
		if code, _, _ := runCLI(t, a); code != 3 {
			t.Fatalf("%s: exit %d", a, code)
		}
	}
}

func TestChangeStatusAndCheck(t *testing.T) {
	tr := g1test.New(t)
	req := tr.Write()
	common := []string{"--repo", tr.Path("head"), "--change", g1test.ChangeID, "--policy", tr.Path("trusted/policy.json"),
		"--policy-path", g1test.PolicyRel, "--subject", tr.Path("subject.json"), "--checks", tr.Path("checks.json"), "--at", "2026-12-09T12:30:00Z"}
	_, viaFile, _ := runCLI(t, "gate", "check", req)
	code, out, _ := runCLI(t, append([]string{"change", "check"}, common...)...)
	if code != 4 || out != strings.Replace(viaFile, "aip gate check:", "aip change check:", 1) {
		t.Fatalf("change check differs from gate check:\n%s\n%s", out, viaFile)
	}
	_, viaFile, _ = runCLI(t, "gate", "status", req)
	code, out, _ = runCLI(t, append([]string{"change", "status"}, common...)...)
	if code != 0 || out != strings.Replace(viaFile, "aip gate status:", "aip change status:", 1) {
		t.Fatalf("change status differs from gate status:\n%s\n%s", out, viaFile)
	}
}
