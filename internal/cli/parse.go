package cli

import (
	"fmt"
	"strings"
)

// invocation is the parsed command line. exit is 0 for help, version, validate and
// resume check (validate and resume check decide their final status when they run),
// 2 for invalid_invocation and 3 for command_unavailable. project marks validate --project.
type invocation struct {
	json, project        bool
	command, topic, path string
	exit                 int
	flags                map[string][]string // the change commands' flags (§8.1 of the G1 candidate)
	// why and usage explain an invalid change invocation in the text output: fixed strings and flag
	// names the grammar knows, never an input token.
	why, usage string
	// references marks validate --project --references; contract, when set, is the envelope's
	// cliContract for this invocation (both: IC-02 revision 5 candidate, ic02-cli-5). Every other
	// invocation leaves contract empty and keeps ic02-cli-4.
	references bool
	contract   string
}

// changeFlags lists, per change subcommand, the flags it accepts: true marks a flag without a value.
// --source alone may repeat. Flags common to every subcommand are added by changeSpec.
var changeFlags = map[string]map[string]bool{
	"init":             {"--title": false, "--requester": false, "--format": false, "--dry-run": true},
	"claim":            eventFlags(false),
	"handoff":          eventFlags(false),
	"release":          eventFlags(false),
	"return":           eventFlags(false),
	"reopen":           eventFlags(false),
	"submit":           eventFlags(true),
	"decision add":     {"--kind": false, "--stage": false, "--text": false, "--id": false, "--dry-run": true},
	"decision resolve": {"--id": false, "--resolution": false, "--by": false, "--status": false, "--dry-run": true},
	"approve": {"--gate": false, "--approver": false, "--key": false, "--reason": false, "--decision": false, "--valid-hours": false,
		"--subject": false, "--checks": false, "--attestations": false, "--parent-policy": false, "--dry-run": true},
	"convert": {"--format": false, "--dry-run": true},
	"repin":   {"--dry-run": true},
	"status":  {"--subject": false, "--checks": false, "--attestations": false, "--parent-policy": false},
	"check":   {"--subject": false, "--checks": false, "--attestations": false, "--parent-policy": false},
}

// repeatable lists the flags that may be given more than once; their order is kept.
var repeatable = map[string]bool{"--source": true, "--parent-policy": true}

// changeUsage is the usage line of each change subcommand, printed after an invalid invocation.
var changeUsage = map[string]string{
	"init":             "aip change init --change <id> --title <text> --requester <kind:id> [--format yaml|json]",
	"claim":            "aip change claim --change <id> --stage <stage> --actor <kind:id[:tool]>",
	"handoff":          "aip change handoff --change <id> --stage <stage> --actor <kind:id[:tool]> --to <kind:id[:tool]> --reason <text>",
	"release":          "aip change release --change <id> --stage <stage> --actor <kind:id[:tool]> --reason <text>",
	"return":           "aip change return --change <id> --stage <stage> --actor <kind:id[:tool]> --target <stage> --reason <text>",
	"reopen":           "aip change reopen --change <id> --stage <stage> --actor <kind:id[:tool]> --reason <text>",
	"submit":           "aip change submit --change <id> --stage <stage> --actor <kind:id[:tool]> [--deliverable <path>] [--source <sourceId@version@sha256|sourceId@version@file:path>]... [--escalate]",
	"decision add":     "aip change decision add --change <id> --kind blocking-question|assumption|decision --stage <stage> --text <text> [--id <id>]",
	"decision resolve": "aip change decision resolve --change <id> --id <id> --resolution <text> --by <kind:id> [--status answered|accepted|rejected]",
	"approve":          "aip change approve --change <id> --gate <gateId> --approver <id> --key <file> --reason <text> [--decision approve|reject] [--valid-hours <n>] [--subject <file> --checks <file> [--attestations <file>]] [--parent-policy <file>]...",
	"convert":          "aip change convert --change <id> --format json",
	"repin":            "aip change repin --change <id> [--policy <file>]",
	"status":           "aip change status [--change <id>] [--subject <file> --checks <file> [--attestations <file>]] [--parent-policy <file>]...",
	"check":            "aip change check [--change <id>] [--subject <file> --checks <file> [--attestations <file>]] [--parent-policy <file>]...",
}

// changeRequired lists the flags a change subcommand cannot run without (besides --change).
var changeRequired = map[string][]string{
	"init":             {"--title", "--requester"},
	"claim":            {"--stage", "--actor"},
	"handoff":          {"--stage", "--actor"},
	"release":          {"--stage", "--actor"},
	"return":           {"--stage", "--actor"},
	"reopen":           {"--stage", "--actor"},
	"submit":           {"--stage", "--actor"},
	"decision add":     {"--kind", "--stage", "--text"},
	"decision resolve": {"--id", "--resolution", "--by"},
	"approve":          {"--gate", "--approver", "--key", "--reason"},
	"convert":          {"--format"},
}

func eventFlags(submit bool) map[string]bool {
	m := map[string]bool{"--stage": false, "--actor": false, "--to": false, "--target": false, "--reason": false,
		"--deliverable": false, "--dry-run": true}
	if submit {
		m["--source"], m["--escalate"] = false, true
	}
	return m
}

// parseChange parses `change <subcommand> [flags]`: every flag known to the subcommand, each at most
// once (except --source and --parent-policy), every value non-empty, required flags present (--change
// is optional for the read-only status and check), --checks and --attestations only with --subject,
// and --subject only with --checks. Anything else is invalid_invocation, with why naming the problem.
func parseChange(tokens []string) invocation {
	in := invocation{exit: 2}
	sub, rest := tokens[0], tokens[1:]
	if sub == "decision" {
		if len(rest) == 0 {
			in.why = "change decision needs a subcommand: add or resolve"
			return in
		}
		sub, rest = "decision "+rest[0], rest[1:]
	}
	spec, ok := changeFlags[sub]
	if !ok {
		in.why = "unknown change subcommand; the subcommands are init, claim, submit, handoff, release, return, reopen, decision add, decision resolve, approve, repin, convert, status, check"
		return in
	}
	in.usage = changeUsage[sub]
	if len(rest) == 1 && rest[0] == "--help" {
		return invocation{command: "help", topic: "change", exit: 0}
	}
	common := map[string]bool{"--repo": false, "--change": false, "--policy": false, "--policy-path": false, "--at": false}
	flags := map[string][]string{}
	for i := 0; i < len(rest); i++ {
		name := rest[i]
		isBool, known := spec[name]
		if !known {
			isBool, known = common[name]
		}
		if !known {
			in.why = fmt.Sprintf("argument %d after \"change %s\" is not a flag this subcommand accepts", i+1, sub)
			if name == "--dry-run" {
				in.why = "change " + sub + " writes nothing and takes no --dry-run"
			}
			return in
		}
		if len(flags[name]) > 0 && !repeatable[name] {
			in.why = "flag " + name + " is given more than once"
			return in
		}
		if isBool {
			flags[name] = append(flags[name], "")
			continue
		}
		if i+1 >= len(rest) {
			in.why = "flag " + name + " needs a value"
			return in
		}
		if rest[i+1] == "" {
			in.why = "flag " + name + " has an empty value"
			return in
		}
		i++
		flags[name] = append(flags[name], rest[i])
	}
	required := changeRequired[sub]
	if sub != "status" && sub != "check" {
		required = append([]string{"--change"}, required...)
	}
	var missing []string
	for _, r := range required {
		if len(flags[r]) == 0 {
			missing = append(missing, r)
		}
	}
	if len(missing) > 0 {
		in.why = "missing required flag " + strings.Join(missing, ", ")
		return in
	}
	hasSubject := len(flags["--subject"]) > 0
	if hasSubject != (len(flags["--checks"]) > 0) || (len(flags["--attestations"]) > 0 && !hasSubject) {
		in.why = "--checks and --attestations need --subject, and --subject needs --checks"
		return in
	}
	return invocation{command: "change " + sub, flags: flags, exit: 0}
}

func unavailable(s string) bool {
	switch s {
	case "init", "status", "next", "claim", "transition", "verify", "handoff":
		return true
	}
	return false
}

// g1Command reports the two-token G1 commands of IC-02 revision 4.
func g1Command(a, b string) bool {
	return a == "gate" && (b == "check" || b == "subject" || b == "status" || b == "event") || a == "approval" && b == "sign"
}

// isPath accepts a positional file operand: never empty, never starting with "-"
// (before the delimiter such a token is a flag, after it the token is already
// invalid), and ending in exactly one of the case-sensitive suffixes.
func isPath(s string, suffixes ...string) bool {
	if s == "" || s[0] == '-' {
		return false
	}
	for _, suffix := range suffixes {
		if strings.HasSuffix(s, suffix) {
			return true
		}
	}
	return false
}

func parse(args []string) invocation {
	in := invocation{exit: 2}
	var tokens []string
	after, invalid, count := false, false, 0
	for _, s := range args {
		if !after && s == "--" {
			after = true
			continue
		}
		if !after && s == "--json" {
			count++
			in.json = true
			continue
		}
		if after && len(s) > 0 && s[0] == '-' {
			invalid = true
		}
		tokens = append(tokens, s)
	}
	if invalid || count > 1 {
		return in
	}
	// G1 candidate change-record authoring (`change ...`, flags, no operand).
	if len(tokens) >= 2 && tokens[0] == "change" {
		if len(tokens) == 2 && tokens[1] == "--help" {
			in.command, in.topic, in.exit = "help", "change", 0
			return in
		}
		out := parseChange(tokens[1:])
		out.json = in.json
		return out
	}
	switch len(tokens) {
	case 0:
		in.command, in.topic, in.exit = "help", "root", 0
	case 1:
		switch tokens[0] {
		case "help", "--help":
			in.command, in.topic, in.exit = "help", "root", 0
		case "version", "--version":
			in.command, in.exit = "version", 0
		default:
			if unavailable(tokens[0]) {
				in.command, in.exit = tokens[0], 3
			}
		}
	case 2:
		switch tokens[0] {
		case "help":
			switch tokens[1] {
			case "help", "--help":
				in.command, in.topic, in.exit = "help", "help", 0
			case "version", "validate", "resume", "gate", "approval", "change":
				in.command, in.topic, in.exit = "help", tokens[1], 0
			default:
				if unavailable(tokens[1]) {
					in.command, in.exit = tokens[1], 3
				}
			}
		case "version", "resume", "gate", "approval":
			if tokens[1] == "--help" {
				in.command, in.topic, in.exit = "help", tokens[0], 0
			}
		case "validate":
			if tokens[1] == "--help" {
				in.command, in.topic, in.exit = "help", "validate", 0
			} else if tokens[1] == "--project" {
				in.command, in.project, in.exit = "validate", true, 0
			} else if isPath(tokens[1], ".md", ".yaml", ".yml") {
				in.command, in.path, in.exit = "validate", tokens[1], 0
			}
		}
	case 3:
		// IC-02 revision 5 (Proposed candidate): exactly validate --project --references.
		if tokens[0] == "validate" && tokens[1] == "--project" && tokens[2] == "--references" {
			in.command, in.project, in.references, in.contract, in.exit = "validate", true, true, contractReferences, 0
		}
		if tokens[0] == "resume" && tokens[1] == "check" {
			if tokens[2] == "--help" {
				in.command, in.topic, in.exit = "help", "resume", 0
			} else if isPath(tokens[2], ".json") {
				in.command, in.path, in.exit = "resume check", tokens[2], 0
			}
		}
		// IC-02 revision 4 (G1 candidate).
		if g1Command(tokens[0], tokens[1]) {
			if tokens[2] == "--help" {
				in.command, in.topic, in.exit = "help", tokens[0], 0
			} else if isPath(tokens[2], ".json") {
				in.command, in.path, in.exit = tokens[0]+" "+tokens[1], tokens[2], 0
			}
		}
	case 4:
		// IC-02 revision 5 help row. help validate and validate --help keep their ic02-cli-4 bytes.
		if tokens[0] == "validate" && tokens[1] == "--project" && tokens[2] == "--references" && tokens[3] == "--help" {
			in.command, in.topic, in.contract, in.exit = "help", "validate-references", contractReferences, 0
		}
	}
	return in
}
