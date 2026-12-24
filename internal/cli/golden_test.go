package cli

// Golden stdout, stderr and exit bytes for every ic02-cli-4 grammar row (IC-02 revisions 2 and 3, D07-R2
// §3.1), each in text and --json mode, in this process. The expected bytes are literals; they are
// not produced by the encoder under test.

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

const (
	gRootText     = "AIP CLI\nUsage: aip [--json] <command>\nCommands: help, version, validate, resume check, gate check, gate subject, gate status, gate event, approval sign, change\nCoverage: structural validation, supplied-snapshot resume checks, candidate G1 gate checks and G1 lifecycle views on supplied inputs, and candidate G1 change-record authoring (only change writes, only under .ai/changes/<changeId>/); no Core lifecycle or closure; a local gate pass is never authority.\n"
	gHelpText     = "Usage: aip [--json] help [help|version]\nShow scaffold help; no project access.\n"
	gVersionHelp  = "Usage: aip [--json] version\nShow development label; no protocol compatibility claim.\n"
	gValidateHelp = "Usage: aip [--json] validate [--] <file.md|file.yaml|file.yml>\n       aip [--json] validate --project\nValidate one local artifact, or the project found from the current directory, against the embedded Accepted S6 catalog; structural-only coverage, references not resolved.\n"
	gResumeHelp   = "Usage: aip [--json] resume check [--] <snapshot.json>\nCheck one supplied resume snapshot for consistency; never authorizes a resume.\n"
	gVersionText  = "aip dev-scaffold\n"

	// JSON string literals of the help texts (encoding/json escapes <, > and &).
	gRootJSON     = `"AIP CLI\nUsage: aip [--json] \u003ccommand\u003e\nCommands: help, version, validate, resume check, gate check, gate subject, gate status, gate event, approval sign, change\nCoverage: structural validation, supplied-snapshot resume checks, candidate G1 gate checks and G1 lifecycle views on supplied inputs, and candidate G1 change-record authoring (only change writes, only under .ai/changes/\u003cchangeId\u003e/); no Core lifecycle or closure; a local gate pass is never authority.\n"`
	gHelpJSON     = `"Usage: aip [--json] help [help|version]\nShow scaffold help; no project access.\n"`
	gVersionHJSON = `"Usage: aip [--json] version\nShow development label; no protocol compatibility claim.\n"`
	gValidateJSON = `"Usage: aip [--json] validate [--] \u003cfile.md|file.yaml|file.yml\u003e\n       aip [--json] validate --project\nValidate one local artifact, or the project found from the current directory, against the embedded Accepted S6 catalog; structural-only coverage, references not resolved.\n"`
	gResumeJSON   = `"Usage: aip [--json] resume check [--] \u003csnapshot.json\u003e\nCheck one supplied resume snapshot for consistency; never authorizes a resume.\n"`
	gVersionData  = `{"name":"aip","version":"dev-scaffold","coverage":"scaffold-only"}`

	gInvalidText     = "aip: invalid_invocation: Invalid invocation.\nRun aip help.\n"
	gUnavailableText = "aip: command_unavailable: Command is unavailable in this scaffold.\nImplemented: help, version, validate, resume check, gate check, gate subject, gate status, gate event, approval sign, change.\n"
	gInternalText    = "aip: internal_error: Internal CLI failure.\nReport this failure with the CLI version.\n"
	gOutputText      = "aip: output_error: Unable to write CLI output.\nCheck the output destination.\n"
	gInvalidErr      = `{"code":"invalid_invocation","message":"Invalid invocation.","hint":"Run aip help."}`
	gUnavailableErr  = `{"code":"command_unavailable","message":"Command is unavailable in this scaffold.","hint":"Implemented: help, version, validate, resume check, gate check, gate subject, gate status, gate event, approval sign, change."}`
	gInternalErr     = `{"code":"internal_error","message":"Internal CLI failure.","hint":"Report this failure with the CLI version."}`
	gOutputErr       = `{"code":"output_error","message":"Unable to write CLI output.","hint":"Check the output destination."}`
	gRejectedErr     = `{"code":"validation_failed","message":"Input was rejected.","hint":"Fix the reported diagnostics."}`
)

// gEnv is the literal envelope: command is a JSON literal ("null" or a quoted string).
func gEnv(command, data, errJSON string) string {
	ok := "false"
	if errJSON == "null" {
		ok = "true"
	}
	return `{"cliContract":"ic02-cli-4","command":` + command + `,"ok":` + ok + `,"data":` + data + `,"error":` + errJSON + "}\n"
}

func gHelp(topic, text string) string {
	return gEnv(`"help"`, `{"topic":"`+topic+`","text":`+text+`}`, "null")
}

const td = "testdata/"

// golden is one row: args in text mode, and the same args with --json first in JSON mode.
type golden struct {
	row      string
	args     []string
	exit     int
	text     string // stdout for exits 0 and 4, stderr for exits 1, 2 and 3
	jsonWire string
}

func goldenRows() []golden {
	var rows []golden
	add := func(row string, exit int, text, jsonWire string, args ...string) {
		rows = append(rows, golden{row, args, exit, text, jsonWire})
	}
	root := gHelp("root", gRootJSON)
	for _, a := range [][]string{{}, {"help"}, {"--help"}, {"--"}} {
		add("root help", 0, gRootText, root, a...)
	}
	version := gEnv(`"version"`, gVersionData, "null")
	for _, a := range [][]string{{"version"}, {"--version"}, {"--", "version"}} {
		add("version", 0, gVersionText, version, a...)
	}
	helps := []struct {
		args       []string
		topic      string
		text, json string
	}{
		{[]string{"help", "help"}, "help", gHelpText, gHelpJSON},
		{[]string{"help", "--help"}, "help", gHelpText, gHelpJSON},
		{[]string{"help", "version"}, "version", gVersionHelp, gVersionHJSON},
		{[]string{"version", "--help"}, "version", gVersionHelp, gVersionHJSON},
		{[]string{"help", "validate"}, "validate", gValidateHelp, gValidateJSON},
		{[]string{"validate", "--help"}, "validate", gValidateHelp, gValidateJSON},
		{[]string{"help", "resume"}, "resume", gResumeHelp, gResumeJSON},
		{[]string{"resume", "--help"}, "resume", gResumeHelp, gResumeJSON},
		{[]string{"resume", "check", "--help"}, "resume", gResumeHelp, gResumeJSON},
	}
	for _, h := range helps {
		add("command help", 0, h.text, gHelp(h.topic, h.json), h.args...)
	}

	// Validate, exit 0: every family, every accepted extension, with and without "--".
	valid := func(family string) (string, string) {
		return "aip validate: valid\nfamily: " + family + "\ncoverage: structural-only\n",
			gEnv(`"validate"`, `{"coverage":"structural-only","family":"`+family+`","result":"valid","diagnostics":[]}`, "null")
	}
	for _, v := range []struct{ file, family string }{
		{"valid-project-config.yaml", "project-config"},
		{"valid-story.md", "story"},
		{"valid-specification-reference.yml", "specification-reference"},
		{"valid-required-check.yaml", "required-check"},
	} {
		text, wire := valid(v.family)
		add("validate", 0, text, wire, "validate", td+v.file)
		add("validate", 0, text, wire, "validate", "--", td+v.file)
	}
	// Validate, exit 4: every result kind.
	rejectedV := func(result, family, diagText, diagJSON string) (string, string) {
		return "aip validate: rejected\nresult: " + result + "\n" + diagText + "coverage: structural-only\n",
			gEnv(`"validate"`, `{"coverage":"structural-only","family":`+family+`,"result":"`+result+`","diagnostics":[`+diagJSON+`]}`, gRejectedErr)
	}
	for _, r := range []struct {
		file, result, family, diagText, diagJSON string
	}{
		{"schema-invalid.yaml", "schema-invalid", `"project-config"`, "SCHEMA-KEYWORD additionalProperties\nSCHEMA-KEYWORD type\n", `{"code":"SCHEMA-KEYWORD","location":"additionalProperties"},{"code":"SCHEMA-KEYWORD","location":"type"}`},
		{"structural-reject.yaml", "structural-reject", "null", "D3-ALIAS stream\n", `{"code":"D3-ALIAS","location":"stream"}`},
		{"unsupported-version.yaml", "unsupported-version", "null", "SCHEMA-VERSION-UNSUPPORTED /schemaVersion\n", `{"code":"SCHEMA-VERSION-UNSUPPORTED","location":"/schemaVersion"}`},
		{"form-mismatch.yaml", "form-mismatch", "null", "FORM-FAMILY-MISMATCH /schemaVersion\n", `{"code":"FORM-FAMILY-MISMATCH","location":"/schemaVersion"}`},
		{"missing.md", "input-unreadable", "null", "", ""},
	} {
		text, wire := rejectedV(r.result, r.family, r.diagText, r.diagJSON)
		add("validate", 4, text, wire, "validate", td+r.file)
		add("validate", 4, text, wire, "validate", "--", td+r.file)
	}

	// Resume check, exits 0 and 4.
	consistentText := "aip resume check: consistent\ncoverage: supplied-snapshot-only\nauthorized: false\n"
	consistentWire := gEnv(`"resume check"`, `{"coverage":"supplied-snapshot-only","consistent":true,"authorized":false,"codes":[]}`, "null")
	add("resume check", 0, consistentText, consistentWire, "resume", "check", td+"resume-consistent.json")
	add("resume check", 0, consistentText, consistentWire, "resume", "check", "--", td+"resume-consistent.json")
	inconsistent := func(codes ...string) (string, string) {
		return "aip resume check: inconsistent\n" + strings.Join(codes, "\n") + "\ncoverage: supplied-snapshot-only\nauthorized: false\n",
			gEnv(`"resume check"`, `{"coverage":"supplied-snapshot-only","consistent":false,"authorized":false,"codes":["`+strings.Join(codes, `","`)+`"]}`, gRejectedErr)
	}
	for _, r := range []struct {
		file  string
		codes []string
	}{
		{"resume-inconsistent.json", []string{"RES-CLAIM-MISMATCH", "RES-STORY-MISMATCH"}},
		{"resume-invalid.json", []string{"RES-INPUT-INVALID"}},
		{"missing.json", []string{"RES-INPUT-UNREADABLE"}},
	} {
		text, wire := inconsistent(r.codes...)
		add("resume check", 4, text, wire, "resume", "check", td+r.file)
		add("resume check", 4, text, wire, "resume", "check", "--", td+r.file)
	}

	// Exit 3: a sole known unavailable command, or help plus one of them.
	for _, c := range []string{"init", "status", "next", "claim", "transition", "verify", "handoff"} {
		wire := gEnv(`"`+c+`"`, "null", gUnavailableErr)
		add("command_unavailable", 3, gUnavailableText, wire, c)
		add("command_unavailable", 3, gUnavailableText, wire, "help", c)
	}

	// Exit 2: anything else, including the D07-R2 boundaries.
	invalid := gEnv("null", "null", gInvalidErr)
	for _, a := range [][]string{
		{"validate"}, {"validate", td + "valid-story.md", td + "valid-story.md"}, {"validate", "x.json"}, {"validate", "x.txt"},
		{"validate", "x.MD"}, {"validate", "x.yaml.bak"}, {"validate", "--profile", "lite"}, {"validate", "--protocol-version", "candidate-protocol-b01"},
		{"validate", "-x.md"}, {"validate", "--", "-x.md"}, {"validate", ""}, {"validate", "--help", "x.md"},
		{"resume"}, {"resume", "X"}, {"resume", "x.json"}, {"resume", "check"}, {"resume", "check", "x.yaml"}, {"resume", "check", "x.JSON"},
		{"resume", "check", "a.json", "b.json"}, {"resume", "check", "--", "--help"}, {"help", "resume", "check"}, {"help", "check"}, {"check"},
		{"bogus"}, {"Version"}, {""}, {"-h"}, {"-v"}, {"--json=true"}, {"--help", "--version"}, {"version", "extra"},
		{"version", "--help", "--bad"}, {"help", "bogus"}, {"--", "--json"}, {"--", "--help"}, {"--", "--version"},
		{"version", "--", "--help"}, {"--", "--"}, {"--bad"}, {"help", "validate", "x.md"},
	} {
		add("invalid_invocation", 2, gInvalidText, invalid, a...)
	}
	return rows
}

func runGolden(t *testing.T, args []string, exit int, want string) {
	t.Helper()
	runGoldenWith(t, defaultDeps(), args, exit, want)
}

// runGoldenWith is runGolden with the test's own dependencies.
func runGoldenWith(t *testing.T, d *deps, args []string, exit int, want string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := d.run(args, &out, &errOut)
	wantOut, wantErr := want, ""
	if exit != 0 && exit != 4 {
		wantOut, wantErr = "", want
	}
	if code != exit || out.String() != wantOut || errOut.String() != wantErr {
		t.Fatalf("%q:\n exit %d want %d\n stdout %q\n want   %q\n stderr %q\n want   %q", args, code, exit, out.String(), wantOut, errOut.String(), wantErr)
	}
}

func TestGoldenGrammar(t *testing.T) {
	rows := goldenRows()
	seen := map[string]bool{}
	for _, g := range rows {
		seen[g.row] = true
		runGolden(t, g.args, g.exit, g.text)
		runGolden(t, append([]string{"--json"}, g.args...), g.exit, g.jsonWire)
		// --json may also appear later, before any "--".
		if !containsString(g.args, "--") {
			runGolden(t, append(append([]string{}, g.args...), "--json"), g.exit, g.jsonWire)
		}
	}
	for _, row := range []string{"root help", "version", "command help", "validate", "resume check", "command_unavailable", "invalid_invocation"} {
		if !seen[row] {
			t.Fatalf("grammar row %q has no golden case", row)
		}
	}
	// JSON selection stays independent of invalid tokens and duplicates.
	runGolden(t, []string{"--json", "--json", "version"}, 2, gEnv("null", "null", gInvalidErr))
	runGolden(t, []string{"--bad", "--json"}, 2, gEnv("null", "null", gInvalidErr))
	runGolden(t, []string{"validate", "--json", "--json", td + "valid-story.md"}, 2, gEnv("null", "null", gInvalidErr))
	runGolden(t, []string{"version", "--json", "--help"}, 0, gHelp("version", gVersionHJSON))
	runGolden(t, []string{"validate", td + "valid-story.md", "--", "--json"}, 2, gInvalidText)
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Exit 1 internal_error: injected command failures, with the same golden bytes in both modes.
func TestGoldenInternalError(t *testing.T) {
	d := defaultDeps()
	d.validate = func(*deps, string) (validateData, error) { return validateData{}, errors.New("injected") }
	d.resume = func(*deps, string) ([]string, int) { return []string{"RES-CHECK-ERROR"}, 1 }
	wire := gEnv("null", "null", gInternalErr)
	for _, args := range [][]string{{"validate", td + "valid-story.md"}, {"resume", "check", td + "resume-consistent.json"}} {
		runGoldenWith(t, d, args, 1, gInternalText)
		runGoldenWith(t, d, append([]string{"--json"}, args...), 1, wire)
	}
	// Results that break the result invariants are internal failures, never success.
	d.validate = func(*deps, string) (validateData, error) { return validateData{Result: "valid"}, nil }
	d.resume = func(*deps, string) ([]string, int) { return nil, 0 }
	for _, args := range [][]string{{"validate", td + "valid-story.md"}, {"resume", "check", td + "resume-consistent.json"}} {
		runGoldenWith(t, d, args, 1, gInternalText)
	}
	d.resume = func(*deps, string) ([]string, int) { return []string{"RES-X"}, 0 }
	runGoldenWith(t, d, []string{"resume", "check", td + "resume-consistent.json"}, 1, gInternalText)
	d.resume = func(*deps, string) ([]string, int) { return []string{}, 4 }
	runGoldenWith(t, d, []string{"resume", "check", td + "resume-consistent.json"}, 1, gInternalText)
}

// Injected stdout and stderr failures, for every stdout-producing outcome (exits 0 and 4) and
// every stderr-producing one (exits 2 and 3): never exit 0, one output_error attempt, no retry.
func TestGoldenWriteFailures(t *testing.T) {
	stdoutCases := [][]string{
		{"help"}, {"version"}, {"help", "resume"},
		{"validate", td + "valid-story.md"}, {"validate", td + "schema-invalid.yaml"},
		{"resume", "check", td + "resume-consistent.json"}, {"resume", "check", td + "resume-inconsistent.json"},
	}
	for _, args := range stdoutCases {
		for _, asJSON := range []bool{false, true} {
			a, want := args, gOutputText
			if asJSON {
				a, want = append([]string{"--json"}, args...), gEnv("null", "null", gOutputErr)
			}
			for _, short := range []bool{false, true} {
				out := &failingWriter{short: short}
				var errOut bytes.Buffer
				if code := Run(a, out, &errOut); code != 1 || out.calls != 1 || errOut.String() != want {
					t.Fatalf("%q short=%v: exit %d calls %d stderr %q", a, short, code, out.calls, errOut.String())
				}
			}
			out, errOut := &failingWriter{}, &failingWriter{}
			if code := Run(a, out, errOut); code != 1 || out.calls != 1 || errOut.calls != 1 {
				t.Fatalf("%q both streams: exit %d", a, code)
			}
		}
	}
	for _, args := range [][]string{{"bogus"}, {"validate"}, {"init"}, {"help", "handoff"}} {
		for _, a := range [][]string{args, append([]string{"--json"}, args...)} {
			var out bytes.Buffer
			errOut := &failingWriter{}
			if code := Run(a, &out, errOut); code != 1 || errOut.calls != 1 || out.Len() != 0 {
				t.Fatalf("%q stderr failure: exit %d calls %d", a, code, errOut.calls)
			}
		}
	}
	// An internal failure whose stderr write fails still returns 1, not 0.
	d := defaultDeps()
	d.validate = func(*deps, string) (validateData, error) { return validateData{}, errors.New("injected") }
	errOut := &failingWriter{}
	var out bytes.Buffer
	if code := d.run([]string{"validate", td + "valid-story.md"}, &out, errOut); code != 1 || errOut.calls != 1 || out.Len() != 0 {
		t.Fatalf("internal failure with broken stderr: exit %d", code)
	}
}
