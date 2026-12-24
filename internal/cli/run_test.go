package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"testing"
)

// TestContract keeps the original spot checks, superseded for ic02-cli-2 (IC-02 revision 2) and ic02-cli-4 (revision 3):
// the cliContract value, and "validate" without a path is now invalid_invocation (exit 2).
func TestContract(t *testing.T) {
	tests := []struct {
		args     []string
		exit     int
		out, err string
	}{
		{[]string{"version"}, 0, "aip dev-scaffold\n", ""},
		{[]string{"--json", "version"}, 0, "{\"cliContract\":\"ic02-cli-4\",\"command\":\"version\",\"ok\":true,\"data\":{\"name\":\"aip\",\"version\":\"dev-scaffold\",\"coverage\":\"scaffold-only\"},\"error\":null}\n", ""},
		{[]string{"help"}, 0, "AIP CLI\nUsage: aip [--json] <command>\nCommands: help, version, validate, resume check, gate check, gate subject, gate status, gate event, approval sign, change\nCoverage: structural validation, supplied-snapshot resume checks, candidate G1 gate checks and G1 lifecycle views on supplied inputs, and candidate G1 change-record authoring (only change writes, only under .ai/changes/<changeId>/); no Core lifecycle or closure; a local gate pass is never authority.\n", ""},
		{[]string{"--json", "bogus"}, 2, "", "{\"cliContract\":\"ic02-cli-4\",\"command\":null,\"ok\":false,\"data\":null,\"error\":{\"code\":\"invalid_invocation\",\"message\":\"Invalid invocation.\",\"hint\":\"Run aip help.\"}}\n"},
		{[]string{"validate"}, 2, "", "aip: invalid_invocation: Invalid invocation.\nRun aip help.\n"},
		{[]string{"init"}, 3, "", "aip: command_unavailable: Command is unavailable in this scaffold.\nImplemented: help, version, validate, resume check, gate check, gate subject, gate status, gate event, approval sign, change.\n"},
	}
	for _, tt := range tests {
		var out, err bytes.Buffer
		code := Run(tt.args, &out, &err)
		if code != tt.exit || out.String() != tt.out || err.String() != tt.err {
			t.Fatalf("%q: %d %q %q", tt.args, code, out.String(), err.String())
		}
	}
}

func TestArgumentGrammar(t *testing.T) {
	valid := [][]string{nil, {"--"}, {"--", "version"}, {"help", "help"}, {"help", "version"}, {"help", "--help"}, {"version", "--help"}, {"version", "--json", "--help"}, {"--help"}, {"--version"},
		{"help", "validate"}, {"validate", "--help"}, {"help", "resume"}, {"resume", "--help"}, {"resume", "check", "--help"}}
	for _, args := range valid {
		var out, err bytes.Buffer
		if Run(args, &out, &err) != 0 || err.Len() != 0 {
			t.Fatalf("valid %q rejected", args)
		}
	}
	invalid := [][]string{{""}, {"Version"}, {"-h"}, {"-v"}, {"--format", "json"}, {"--json=true"}, {"--help", "--version"}, {"version", "extra"}, {"version", "--help", "--bad"}, {"--", "--help"}, {"--", "--version"}, {"version", "--", "--help"}, {"--", "--"}, {"--json", "--json"}, {"validate", "--profile", "lite"}, {"help", "bogus"},
		{"validate"}, {"validate", "a.md", "b.md"}, {"validate", "a.json"}, {"validate", "a.MD"}, {"validate", "--protocol-version", "X"}, {"validate", "-a.md"}, {"validate", "--", "-a.md"}, {"validate", ""},
		{"resume"}, {"resume", "x.json"}, {"resume", "check"}, {"resume", "check", "a.yaml"}, {"resume", "check", "a.json", "b.json"}, {"resume", "check", "--", "--help"}, {"help", "resume", "check"}, {"help", "check"}, {"check"}}
	for _, args := range invalid {
		var out, err bytes.Buffer
		if Run(args, &out, &err) != 2 || out.Len() != 0 {
			t.Fatalf("invalid %q accepted", args)
		}
	}
	for _, cmd := range []string{"init", "status", "next", "claim", "transition", "verify", "handoff"} {
		for _, args := range [][]string{{cmd}, {"help", cmd}, {cmd, "--json"}} {
			var out, err bytes.Buffer
			if Run(args, &out, &err) != 3 || out.Len() != 0 {
				t.Fatalf("unavailable %q", args)
			}
		}
	}
}

type failingWriter struct {
	short bool
	calls int
}

func (w *failingWriter) Write(b []byte) (int, error) {
	w.calls++
	if w.short {
		return len(b) - 1, nil
	}
	return 0, errors.New("injected")
}

func TestWriteFailure(t *testing.T) {
	for _, short := range []bool{false, true} {
		for _, asJSON := range []bool{false, true} {
			out := &failingWriter{short: short}
			var err bytes.Buffer
			args := []string{"version"}
			if asJSON {
				args = append(args, "--json")
			}
			if Run(args, out, &err) != 1 || out.calls != 1 {
				t.Fatal("write failure did not fail once")
			}
			if asJSON {
				var e envelope
				if json.Unmarshal(err.Bytes(), &e) != nil || e.Error.Code != "output_error" || e.Command != nil {
					t.Fatal(err.String())
				}
			} else if err.String() != "aip: output_error: Unable to write CLI output.\nCheck the output destination.\n" {
				t.Fatal(err.String())
			}
		}
	}
	err := &failingWriter{}
	if Run([]string{"bogus"}, io.Discard, err) != 1 || err.calls != 1 {
		t.Fatal("stderr failure retried")
	}
	out := &failingWriter{}
	err = &failingWriter{}
	if Run([]string{"version"}, out, err) != 1 || err.calls != 1 {
		t.Fatal("both streams failure")
	}
}

func TestInternalFailure(t *testing.T) {
	for _, in := range []invocation{{command: "impossible"}, {command: "help", topic: "impossible", json: true}, {exit: 7}} {
		var out, err bytes.Buffer
		if defaultDeps().execute(in, &out, &err) != 1 || out.Len() != 0 || !bytes.Contains(err.Bytes(), []byte("internal_error")) {
			t.Fatal("invalid dispatch did not fail")
		}
	}
}

func TestJSONEscaping(t *testing.T) {
	var out, err bytes.Buffer
	Run([]string{"--json", "help"}, &out, &err)
	var e struct {
		Data helpData `json:"data"`
	}
	if json.Unmarshal(out.Bytes(), &e) != nil || e.Data.Text != rootHelp || bytes.Count(out.Bytes(), []byte{'\n'}) != 1 {
		t.Fatal("help framing/escaping")
	}
	out.Reset()
	err.Reset()
	Run([]string{"--json", "secret\"\n<token>"}, &out, &err)
	if bytes.Contains(err.Bytes(), []byte("secret")) || !json.Valid(bytes.TrimSpace(err.Bytes())) {
		t.Fatal("argument leaked or invalid JSON")
	}
}

func FuzzDeterministic(f *testing.F) {
	for _, s := range []string{"version", "--json", "--", "", "help", "\x00", "validate", "x.md", "resume"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		var a, b, c, d bytes.Buffer
		args := []string{"--json", s}
		x := Run(args, &a, &b)
		y := Run(args, &c, &d)
		if x != y || !bytes.Equal(a.Bytes(), c.Bytes()) || !bytes.Equal(b.Bytes(), d.Bytes()) {
			t.Fatal("nondeterministic")
		}
		result := a.Bytes()
		if x != 0 {
			result = b.Bytes()
		}
		if !json.Valid(bytes.TrimSpace(result)) {
			t.Fatal("invalid JSON")
		}
	})
}
