package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const contract = "ic02-cli-4"

const rootHelp = "AIP CLI\nUsage: aip [--json] <command>\nCommands: help, version, validate, resume check, gate check, gate subject, gate status, gate event, approval sign, change\nCoverage: structural validation, supplied-snapshot resume checks, candidate G1 gate checks and G1 lifecycle views on supplied inputs, and candidate G1 change-record authoring (only change writes, only under .ai/changes/<changeId>/); no Core lifecycle or closure; a local gate pass is never authority.\n"
const gateHelp = "Usage: aip [--json] gate check [--] <request.json>\n       aip [--json] gate subject [--] <request.json>\n       aip [--json] gate status [--] <request.json>\n       aip [--json] gate event [--] <event-request.json>\nEvaluate one G1 request, print every gate's subject digest, show each stage's lifecycle state, or validate and print the next event; coverage g1-candidate, inputs supplied; writes no file; a local pass is never authority.\n"
const approvalHelp = "Usage: aip [--json] approval sign [--] <sign-request.json>\nSign one G1 approval with the key file the sign request names and print it; human tool, writes no file, never prints key material.\n"
const changeHelp = "Usage: aip [--json] change init --change <id> --title <text> --requester <kind:id> [--format yaml|json]\n" +
	"       aip [--json] change claim|submit|handoff|release|return|reopen --change <id> --stage <stage> --actor <kind:id[:tool]>\n" +
	"           [--to <kind:id[:tool]>] [--target <stage>] [--reason <text>] [--deliverable <path>]\n" +
	"           [--source <sourceId@version@sha256|sourceId@version@file:path>]... [--escalate]   (--source and --escalate: submit only)\n" +
	"       aip [--json] change decision add --change <id> --kind blocking-question|assumption|decision --stage <stage> --text <text> [--id <id>]\n" +
	"       aip [--json] change decision resolve --change <id> --id <id> --resolution <text> --by <kind:id> [--status answered|accepted|rejected]\n" +
	"       aip [--json] change approve --change <id> --gate <gateId> --approver <id> --key <private key file> --reason <text>\n" +
	"           [--decision approve|reject] [--valid-hours <n>] [--subject <subject.json> --checks <checks.json> [--attestations <file>]]\n" +
	"       aip [--json] change repin --change <id>   (pin the record to the current policy file; approvals signed before must be signed again)\n" +
	"       aip [--json] change convert --change <id> --format json   (move a record that outgrew change.yaml to change.json; one way)\n" +
	"       aip [--json] change status|check [--change <id>] [--subject <subject.json> --checks <checks.json> [--attestations <file>]]\n" +
	"           (without --change: the only change under <repo>/.ai/changes/, or with --subject the change directory the pull request adds)\n" +
	"       approve, status, check: [--parent-policy <file>]... (parent policy layers, most general first)\n" +
	"Common: [--repo <dir>] (default .) [--policy <file>] (default <repo>/.ai/standards/aip-governance.yaml) [--policy-path <path>]\n" +
	"        [--at <RFC 3339 UTC time>] (default: the system clock) [--dry-run] (writing commands)\n" +
	"Write the G1 change record under <repo>/.ai/changes/<id>/ (the change file and approvals/<gate>-<approver>.json only; convert also removes the YAML change file it replaced): events are checked as gate event checks them, approvals signed as approval sign signs them; status and check evaluate in memory and write nothing. The key file must lie outside the repository and is never printed. Conveniences only: the gate verdict never depends on which tool wrote the record; a local pass is never authority.\n"
const helpHelp = "Usage: aip [--json] help [help|version]\nShow scaffold help; no project access.\n"
const versionHelp = "Usage: aip [--json] version\nShow development label; no protocol compatibility claim.\n"
const validateHelp = "Usage: aip [--json] validate [--] <file.md|file.yaml|file.yml>\n       aip [--json] validate --project\nValidate one local artifact, or the project found from the current directory, against the embedded Accepted S6 catalog; structural-only coverage, references not resolved.\n"
const resumeHelp = "Usage: aip [--json] resume check [--] <snapshot.json>\nCheck one supplied resume snapshot for consistency; never authorizes a resume.\n"

type diagnostic struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint"`
}
type envelope struct {
	Contract string      `json:"cliContract"`
	Command  *string     `json:"command"`
	OK       bool        `json:"ok"`
	Data     any         `json:"data"`
	Error    *diagnostic `json:"error"`
}
type helpData struct {
	Topic string `json:"topic"`
	Text  string `json:"text"`
}
type versionData struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Coverage string `json:"coverage"`
}

// finding is one validate diagnostic. Neither field ever carries an input value or path.
type finding struct {
	Code     string `json:"code"`
	Location string `json:"location"`
}
type validateData struct {
	Coverage    string    `json:"coverage"`
	Family      *string   `json:"family"`
	Result      string    `json:"result"`
	Diagnostics []finding `json:"diagnostics"`
}
type resumeData struct {
	Coverage   string   `json:"coverage"`
	Consistent bool     `json:"consistent"`
	Authorized bool     `json:"authorized"`
	Codes      []string `json:"codes"`
}

func diagnosticFor(code string) diagnostic {
	switch code {
	case "invalid_invocation":
		return diagnostic{code, "Invalid invocation.", "Run aip help."}
	case "command_unavailable":
		return diagnostic{code, "Command is unavailable in this scaffold.", "Implemented: help, version, validate, resume check, gate check, gate subject, gate status, gate event, approval sign, change."}
	case "validation_failed":
		return diagnostic{code, "Input was rejected.", "Fix the reported diagnostics."}
	case "output_error":
		return diagnostic{code, "Unable to write CLI output.", "Check the output destination."}
	default:
		return diagnostic{"internal_error", "Internal CLI failure.", "Report this failure with the CLI version."}
	}
}

// encode returns the text, or one compact JSON envelope plus LF. ok is true only
// without a diagnostic; exit 4 carries both a result object and validation_failed.
func encode(in invocation, data any, d *diagnostic, text string) ([]byte, error) {
	if !in.json {
		return []byte(text), nil
	}
	var command *string
	if in.command != "" {
		command = &in.command
	}
	cliContract := contract
	if in.contract != "" {
		cliContract = in.contract
	}
	b, err := json.Marshal(envelope{cliContract, command, d == nil, data, d})
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func renderError(in invocation, code string) []byte {
	d := diagnosticFor(code)
	text := "aip: " + d.Code + ": " + d.Message + "\n" + d.Hint + "\n"
	if code == "invalid_invocation" && in.why != "" {
		// A change invocation says what is wrong and how the subcommand is called (text only; the JSON
		// diagnostic keeps its fixed fields). why and usage hold no input token.
		text = "aip: " + d.Code + ": " + d.Message + "\n" + in.why + "\n"
		if in.usage != "" {
			text += "usage: " + in.usage + "\n"
		}
		text += "Run aip help change.\n"
	}
	b, _ := encode(in, nil, &d, text)
	return b // All error fields are fixed strings; serialization cannot fail.
}

// errInternal marks a command failure that maps to exit 1 internal_error.
var errInternal = errors.New("internal command failure")

// render returns the output bytes and the exit status. Exits 0 and 4 go to stdout,
// 2 and 3 to stderr; an error means exit 1 internal_error.
func (d *deps) render(in invocation) ([]byte, int, error) {
	switch in.exit {
	case 2:
		return renderError(in, "invalid_invocation"), 2, nil
	case 3:
		return renderError(in, "command_unavailable"), 3, nil
	case 0:
	default:
		return nil, 1, errors.New("invalid dispatch result")
	}
	switch in.command {
	case "version":
		b, err := encode(in, versionData{"aip", "dev-scaffold", "scaffold-only"}, nil, "aip dev-scaffold\n")
		return b, 0, err
	case "help":
		var text string
		switch in.topic {
		case "root":
			text = rootHelp
		case "help":
			text = helpHelp
		case "version":
			text = versionHelp
		case "validate":
			text = validateHelp
		case "resume":
			text = resumeHelp
		case "gate":
			text = gateHelp
		case "approval":
			text = approvalHelp
		case "change":
			text = changeHelp
		case "validate-references":
			text = referencesHelp
		default:
			return nil, 1, errors.New("invalid help topic")
		}
		b, err := encode(in, helpData{in.topic, text}, nil, text)
		return b, 0, err
	case "validate":
		if in.references {
			data, err := d.references(d)
			if err != nil {
				return nil, 1, err
			}
			return renderReferences(in, data)
		}
		if in.project {
			data, err := d.project(d)
			if err != nil {
				return nil, 1, err
			}
			return renderProject(in, data)
		}
		data, err := d.validate(d, in.path)
		if err != nil {
			return nil, 1, err
		}
		return renderValidate(in, data)
	case "resume check":
		codes, exit := d.resume(d, in.path)
		if exit != 0 && exit != 4 {
			return nil, 1, errInternal
		}
		return renderResume(in, codes, exit)
	case "gate check":
		r, err := d.gateCheck(d, in.path)
		if err != nil {
			return nil, 1, err
		}
		return renderGateCheck(in, r)
	case "gate subject":
		rep, err := d.gateSubject(d, in.path)
		if err != nil {
			return nil, 1, err
		}
		return renderGateSubject(in, rep)
	case "gate status":
		rep, err := d.gateStatus(d, in.path)
		if err != nil {
			return nil, 1, err
		}
		return renderGateStatus(in, rep)
	case "gate event":
		ev, findings, err := d.gateEvent(d, in.path)
		if err != nil {
			return nil, 1, err
		}
		return renderGateEvent(in, ev, findings)
	case "approval sign":
		a, findings, err := d.approvalSign(d, in.path)
		if err != nil {
			return nil, 1, err
		}
		return renderApprovalSign(in, a, findings)
	}
	if strings.HasPrefix(in.command, "change ") {
		return d.renderChange(in)
	}
	return nil, 1, errors.New("invalid command dispatch")
}

func renderValidate(in invocation, data validateData) ([]byte, int, error) {
	if data.Result == "valid" {
		if data.Family == nil || len(data.Diagnostics) != 0 {
			return nil, 1, errInternal
		}
		b, err := encode(in, data, nil, "aip validate: valid\nfamily: "+*data.Family+"\ncoverage: structural-only\n")
		return b, 0, err
	}
	var text strings.Builder
	text.WriteString("aip validate: rejected\nresult: " + data.Result + "\n")
	for _, f := range data.Diagnostics {
		text.WriteString(f.Code)
		if f.Location != "" {
			text.WriteString(" " + f.Location)
		}
		text.WriteString("\n")
	}
	text.WriteString("coverage: structural-only\n")
	d := diagnosticFor("validation_failed")
	b, err := encode(in, data, &d, text.String())
	return b, 4, err
}

func renderResume(in invocation, codes []string, exit int) ([]byte, int, error) {
	if codes == nil || (len(codes) == 0) != (exit == 0) {
		return nil, 1, errInternal
	}
	data := resumeData{"supplied-snapshot-only", exit == 0, false, codes}
	if exit == 0 {
		b, err := encode(in, data, nil, "aip resume check: consistent\ncoverage: supplied-snapshot-only\nauthorized: false\n")
		return b, 0, err
	}
	text := "aip resume check: inconsistent\n" + strings.Join(codes, "\n") + "\ncoverage: supplied-snapshot-only\nauthorized: false\n"
	d := diagnosticFor("validation_failed")
	b, err := encode(in, data, &d, text)
	return b, 4, err
}

// renderProject renders the revision-3 project result. A result that breaks its own invariants is
// an internal failure, never a success.
func renderProject(in invocation, data projectData) ([]byte, int, error) {
	if data.Files == nil || data.Project == nil || data.ShadowedRoots == nil || data.Coverage != "structural-only" || data.Scope != "project" || data.Result == "" {
		return nil, 1, errInternal
	}
	valid := data.Result == "valid"
	if valid && (data.Root == nil || data.Summary.Rejected != 0 || data.Summary.Errors != 0) {
		return nil, 1, errInternal
	}
	var text strings.Builder
	writeProject(&text, "aip validate --project", data)
	text.WriteString("coverage: structural-only\n")
	if valid {
		b, err := encode(in, data, nil, text.String())
		return b, 0, err
	}
	d := diagnosticFor("validation_failed")
	b, err := encode(in, data, &d, text.String())
	return b, 4, err
}

// writeProject writes the revision-3 project text from the header line through the summary line;
// the caller adds the coverage line.
func writeProject(text *strings.Builder, head string, data projectData) {
	if data.Result == "valid" {
		text.WriteString(head + ": valid\n")
	} else {
		text.WriteString(head + ": rejected\nresult: " + data.Result + "\n")
	}
	if data.Root != nil {
		text.WriteString("root: " + *data.Root + "\n")
	}
	for _, s := range data.ShadowedRoots {
		text.WriteString("shadowed: " + s + "\n")
	}
	for _, f := range data.Files {
		family := "-"
		if f.Family != nil {
			family = *f.Family
		}
		text.WriteString("file " + f.Result + " " + family + " " + f.Path + "\n")
		for _, d := range f.Diagnostics {
			text.WriteString("  " + d.Code)
			if d.Location != "" {
				text.WriteString(" " + d.Location)
			}
			text.WriteString("\n")
		}
	}
	for _, n := range data.Project {
		text.WriteString(n.Severity + " " + n.Code)
		if n.Path != "" {
			text.WriteString(" " + n.Path)
		}
		text.WriteString("\n")
	}
	fmt.Fprintf(text, "summary: valid=%d rejected=%d errors=%d notices=%d\n",
		data.Summary.Valid, data.Summary.Rejected, data.Summary.Errors, data.Summary.Notices)
}
