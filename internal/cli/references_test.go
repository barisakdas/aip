package cli

// validate --project --references (IC-02 revision 5 candidate, ic02-cli-5): text and JSON goldens, the
// grammar, help, exit codes, links/junctions, case, nested projects and VCS boundaries on real trees
// built at test time, determinism, internal failures, and that validate --project keeps its ic02-cli-4
// bytes on the same trees.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/refgraph"
)

// storyText is the valid-story.md fixture with another id, dependency list and specification list.
func storyText(t testing.TB, id string, deps []string, specs ...string) string {
	t.Helper()
	s := fixture(t, "valid-story.md")
	for _, old := range []string{"id: AIP-003\n", "dependencies:\n  - AIP-002\n", "specifications:\n  - kind: local\n    path: docs/rfcs/AIP_RFC_v1.0.md\n"} {
		if !strings.Contains(s, old) {
			t.Fatalf("valid-story.md lacks %q", old)
		}
	}
	d := "dependencies: []\n"
	if len(deps) > 0 {
		d = "dependencies:\n  - " + strings.Join(deps, "\n  - ") + "\n"
	}
	sp := "specifications:\n"
	for _, x := range specs {
		if strings.HasPrefix(x, "https://") {
			sp += "  - kind: issue\n    url: " + x + "\n"
		} else {
			sp += "  - kind: local\n    path: " + x + "\n"
		}
	}
	s = strings.Replace(s, "id: AIP-003\n", "id: "+id+"\n", 1)
	s = strings.Replace(s, "dependencies:\n  - AIP-002\n", d, 1)
	return strings.Replace(s, "specifications:\n  - kind: local\n    path: docs/rfcs/AIP_RFC_v1.0.md\n", sp, 1)
}

// refTree is a consistent project: every reference resolves.
func refTree(t testing.TB) tree {
	return tree{
		"aip.yaml":                     fixture(t, "valid-project-config.yaml"),
		"checks/story-acceptance.yaml": fixture(t, "valid-required-check.yaml"),
		".ai/standards/risk-policy.md": "# Risk policy\n",
		".ai/standards/checks.md":      "# Checks\n",
		"docs/rfcs/AIP_RFC_v1.0.md":    "# RFC\n",
		"docs/spec/api.md":             "# API\n",
		"plans/AIP-002.md":             storyText(t, "AIP-002", nil, "docs/rfcs/AIP_RFC_v1.0.md"),
		"plans/AIP-003.md":             fixture(t, "valid-story.md"),
		"specs/api.yml":                fixture(t, "valid-specification-reference.yml"),
	}
}

const (
	r1Text = "aip validate --project --references: valid\nroot: <ROOT>\nfile valid project-config aip.yaml\n" +
		"file valid required-check checks/story-acceptance.yaml\nfile valid story plans/AIP-002.md\nfile valid story plans/AIP-003.md\n" +
		"file valid specification-reference specs/api.yml\nsummary: valid=5 rejected=0 errors=0 notices=0\nreferences: consistent\n" +
		"references summary: edges=7 resolved=7 not_resolved=0 rejected=0 errors=0 notices=0\ncoverage: structural-and-references\n" +
		"not assessed: lifecycle, dependency-satisfaction, authority, closure, policy-trust, issue-content\n"
	// r2 is the smallest consistent project, pinned byte for byte in JSON.
	r2JSON = `{"cliContract":"ic02-cli-5","command":"validate","ok":true,"data":{"coverage":"structural-and-references","scope":"project","root":"<ROOT>","shadowedRoots":[],"result":"valid","summary":{"valid":3,"rejected":0,"errors":0,"notices":0},` +
		`"files":[{"path":"aip.yaml","family":"project-config","result":"valid","diagnostics":[]},{"path":"checks/story-acceptance.yaml","family":"required-check","result":"valid","diagnostics":[]},{"path":"plans/S-001.md","family":"story","result":"valid","diagnostics":[]}],"project":[],` +
		`"references":{"result":"consistent","summary":{"edges":4,"resolved":3,"notResolved":1,"rejected":0,"errors":0,"notices":2},` +
		`"edges":[{"from":"aip.yaml","pointer":"/requiredChecks/0","kind":"required-check","target":"checks/story-acceptance.yaml","status":"resolved","reason":""},{"from":"aip.yaml","pointer":"/riskPolicy","kind":"risk-policy","target":".ai/standards/risk-policy.md","status":"resolved","reason":""},` +
		`{"from":"checks/story-acceptance.yaml","pointer":"/policyReference","kind":"policy-reference","target":".ai/standards/checks.md","status":"resolved","reason":""},{"from":"plans/S-001.md","pointer":"/specifications/0","kind":"specification","target":"","status":"not_resolved","reason":"unresolved-issue"}],` +
		`"findings":[{"code":"REF-SPECIFICATIONS-ISSUE-ONLY","severity":"notice","path":"plans/S-001.md","pointer":"/specifications","target":"","reason":"unresolved-issue"},{"code":"REF-ISSUE-NOT-RESOLVED","severity":"notice","path":"plans/S-001.md","pointer":"/specifications/0","target":"","reason":"unresolved-issue"}],` +
		`"notAssessed":["lifecycle","dependency-satisfaction","authority","closure","policy-trust","issue-content"]}},"error":null}` + "\n"
	r2Text = "aip validate --project --references: valid\nroot: <ROOT>\nfile valid project-config aip.yaml\nfile valid required-check checks/story-acceptance.yaml\n" +
		"file valid story plans/S-001.md\nsummary: valid=3 rejected=0 errors=0 notices=0\nreferences: consistent\n" +
		"ref notice REF-SPECIFICATIONS-ISSUE-ONLY plans/S-001.md /specifications - reason=unresolved-issue\n" +
		"ref notice REF-ISSUE-NOT-RESOLVED plans/S-001.md /specifications/0 - reason=unresolved-issue\n" +
		"references summary: edges=4 resolved=3 not_resolved=1 rejected=0 errors=0 notices=2\ncoverage: structural-and-references\n" +
		"not assessed: lifecycle, dependency-satisfaction, authority, closure, policy-trust, issue-content\n"
	// r3: a dangling dependency, a cycle, a missing specification target, a wrong-family required check
	// and a structurally rejected story.
	r3Text = "aip validate --project --references: rejected\nresult: rejected\nroot: <ROOT>\nfile valid project-config aip.yaml\n" +
		"file valid required-check checks/story-acceptance.yaml\nfile valid story plans/A-001.md\nfile valid story plans/A-002.md\n" +
		"file schema-invalid story plans/A-003.md\n  SCHEMA-KEYWORD required\nsummary: valid=4 rejected=1 errors=0 notices=0\nreferences: inconsistent\n" +
		"ref error REF-TARGET-WRONG-FAMILY aip.yaml /requiredChecks/1 plans/A-001.md\n" +
		"ref error REF-DEPENDENCY-CYCLE plans/A-001.md /dependencies A-001 cycle=A-001>A-002>A-001\n" +
		"ref error REF-DEPENDENCY-MISSING plans/A-001.md /dependencies/1 A-003\n" +
		"ref error REF-TARGET-MISSING plans/A-002.md /specifications/0 docs/missing.md\n" +
		"ref notice REF-INPUT-INCOMPLETE - - -\n" +
		"references summary: edges=9 resolved=6 not_resolved=0 rejected=3 errors=4 notices=1\ncoverage: structural-and-references\n" +
		"not assessed: lifecycle, dependency-satisfaction, authority, closure, policy-trust, issue-content\n"
	r3JSON = `{"cliContract":"ic02-cli-5","command":"validate","ok":false,"data":{"coverage":"structural-and-references","scope":"project","root":"<ROOT>","shadowedRoots":[],"result":"rejected","summary":{"valid":4,"rejected":1,"errors":0,"notices":0},"files":[{"path":"aip.yaml","family":"project-config","result":"valid","diagnostics":[]},{"path":"checks/story-acceptance.yaml","family":"required-check","result":"valid","diagnostics":[]},{"path":"plans/A-001.md","family":"story","result":"valid","diagnostics":[]},{"path":"plans/A-002.md","family":"story","result":"valid","diagnostics":[]},{"path":"plans/A-003.md","family":"story","result":"schema-invalid","diagnostics":[{"code":"SCHEMA-KEYWORD","location":"required"}]}],"project":[],"references":{"result":"inconsistent","summary":{"edges":9,"resolved":6,"notResolved":0,"rejected":3,"errors":4,"notices":1},"edges":[{"from":"aip.yaml","pointer":"/requiredChecks/0","kind":"required-check","target":"checks/story-acceptance.yaml","status":"resolved","reason":""},{"from":"aip.yaml","pointer":"/requiredChecks/1","kind":"required-check","target":"plans/A-001.md","status":"rejected","reason":"REF-TARGET-WRONG-FAMILY"},{"from":"aip.yaml","pointer":"/riskPolicy","kind":"risk-policy","target":".ai/standards/risk-policy.md","status":"resolved","reason":""},{"from":"checks/story-acceptance.yaml","pointer":"/policyReference","kind":"policy-reference","target":".ai/standards/checks.md","status":"resolved","reason":""},{"from":"plans/A-001.md","pointer":"/dependencies/0","kind":"dependency","target":"A-002","status":"resolved","reason":""},{"from":"plans/A-001.md","pointer":"/dependencies/1","kind":"dependency","target":"A-003","status":"rejected","reason":"REF-DEPENDENCY-MISSING"},{"from":"plans/A-001.md","pointer":"/specifications/0","kind":"specification","target":"docs/rfcs/AIP_RFC_v1.0.md","status":"resolved","reason":""},{"from":"plans/A-002.md","pointer":"/dependencies/0","kind":"dependency","target":"A-001","status":"resolved","reason":""},{"from":"plans/A-002.md","pointer":"/specifications/0","kind":"specification","target":"docs/missing.md","status":"rejected","reason":"REF-TARGET-MISSING"}],"findings":[{"code":"REF-TARGET-WRONG-FAMILY","severity":"error","path":"aip.yaml","pointer":"/requiredChecks/1","target":"plans/A-001.md","reason":""},{"code":"REF-DEPENDENCY-CYCLE","severity":"error","path":"plans/A-001.md","pointer":"/dependencies","target":"A-001","reason":"","cycle":["A-001","A-002","A-001"]},{"code":"REF-DEPENDENCY-MISSING","severity":"error","path":"plans/A-001.md","pointer":"/dependencies/1","target":"A-003","reason":""},{"code":"REF-TARGET-MISSING","severity":"error","path":"plans/A-002.md","pointer":"/specifications/0","target":"docs/missing.md","reason":""},{"code":"REF-INPUT-INCOMPLETE","severity":"notice","path":"","pointer":"","target":"","reason":""}],"notAssessed":["lifecycle","dependency-satisfaction","authority","closure","policy-trust","issue-content"]}},"error":{"code":"validation_failed","message":"Input was rejected.","hint":"Fix the reported diagnostics."}}` + "\n"
	r4Text = "aip validate --project --references: rejected\nresult: project-config-missing\nerror PROJECT-CONFIG-MISSING\n" +
		"summary: valid=0 rejected=0 errors=1 notices=0\nreferences: not-run\n" +
		"references summary: edges=0 resolved=0 not_resolved=0 rejected=0 errors=0 notices=0\ncoverage: structural-and-references\n" +
		"not assessed: lifecycle, dependency-satisfaction, authority, closure, policy-trust, issue-content\n"
)

func r2Tree(t testing.TB) tree {
	return tree{
		"aip.yaml":                     fixture(t, "valid-project-config.yaml"),
		"checks/story-acceptance.yaml": fixture(t, "valid-required-check.yaml"),
		".ai/standards/risk-policy.md": "# Risk policy\n",
		".ai/standards/checks.md":      "# Checks\n",
		"plans/S-001.md":               storyText(t, "S-001", nil, "https://github.com/org/repo/issues/12"),
	}
}

func r3Tree(t testing.TB) tree {
	tr := refTree(t)
	delete(tr, "plans/AIP-002.md")
	delete(tr, "plans/AIP-003.md")
	delete(tr, "specs/api.yml")
	tr["aip.yaml"] = strings.Replace(tr["aip.yaml"], "    path: checks/story-acceptance.yaml\n",
		"    path: checks/story-acceptance.yaml\n  - kind: local\n    path: plans/A-001.md\n", 1)
	tr["plans/A-001.md"] = storyText(t, "A-001", []string{"A-002", "A-003"}, "docs/rfcs/AIP_RFC_v1.0.md")
	tr["plans/A-002.md"] = storyText(t, "A-002", []string{"A-001"}, "docs/missing.md")
	tr["plans/A-003.md"] = strings.Replace(storyText(t, "A-003", nil, "docs/rfcs/AIP_RFC_v1.0.md"), "status: new\n", "", 1)
	return tr
}

// checkRefGolden compares text and JSON forms, with --json in every accepted position and an
// optional trailing "--", twice each.
func checkRefGolden(t *testing.T, wd, root string, exit int, text, wire string) {
	t.Helper()
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"validate", "--project", "--references"}, expand(text, root, false)},
		{[]string{"validate", "--project", "--references", "--"}, expand(text, root, false)},
	}
	if wire != "" {
		for _, a := range [][]string{{"--json", "validate", "--project", "--references"}, {"validate", "--json", "--project", "--references"},
			{"validate", "--project", "--json", "--references"}, {"validate", "--project", "--references", "--json"}} {
			cases = append(cases, struct {
				args []string
				want string
			}{a, expand(wire, root, true)})
		}
	}
	for _, c := range cases {
		for run := 0; run < 2; run++ {
			got, code := runIn(t, wd, c.args...)
			if code != exit || got != c.want {
				t.Fatalf("%q run %d: exit %d want %d\n got  %q\n want %q", c.args, run, code, exit, got, c.want)
			}
		}
	}
}

type refOutput struct {
	Contract string          `json:"cliContract"`
	Command  string          `json:"command"`
	OK       bool            `json:"ok"`
	Data     *referencesData `json:"data"`
	Error    *diagnostic     `json:"error"`
}

func refsJSON(t testing.TB, wd string) (referencesData, int) {
	t.Helper()
	out, code := runIn(t, wd, "--json", "validate", "--project", "--references")
	var o refOutput
	if err := json.Unmarshal([]byte(out), &o); err != nil || o.Data == nil {
		t.Fatalf("output %q: %v", out, err)
	}
	if o.Contract != contractReferences || o.Command != "validate" || o.OK != (code == 0) || (o.Error == nil) != (code == 0) {
		t.Fatalf("envelope %q", out)
	}
	return *o.Data, code
}

func refCodes(d referencesData) []string {
	var out []string
	for _, f := range d.References.Findings {
		s := f.Severity + " " + f.Code + " " + f.Path + " " + f.Pointer + " " + f.Target
		if f.Reason != "" {
			s += " " + f.Reason
		}
		out = append(out, s)
	}
	return out
}

func TestReferencesGoldens(t *testing.T) {
	t.Run("R1 consistent", func(t *testing.T) {
		root := build(t, refTree(t))
		checkRefGolden(t, root, root, 0, r1Text, "")
		checkRefGolden(t, filepath.Join(root, "plans"), root, 0, r1Text, "") // discovered upward
	})
	t.Run("R2 issue reference stays not_resolved", func(t *testing.T) {
		root := build(t, r2Tree(t))
		checkRefGolden(t, root, root, 0, r2Text, r2JSON)
	})
	t.Run("R3 inconsistent", func(t *testing.T) {
		root := build(t, r3Tree(t))
		checkRefGolden(t, root, root, 4, r3Text, r3JSON)
	})
	t.Run("R4 no project: references not run", func(t *testing.T) {
		root := build(t, tree{"README.md": "# x\n"})
		checkRefGolden(t, root, root, 4, r4Text, "")
	})
}

// TestReferencesLeaveProjectBytes: on the same trees, validate --project keeps exactly its ic02-cli-4
// output, and its result never depends on references.
func TestReferencesLeaveProjectBytes(t *testing.T) {
	root := build(t, r3Tree(t))
	text, code := runIn(t, root, "validate", "--project")
	wire, _ := runIn(t, root, "--json", "validate", "--project")
	if code != 4 || !strings.HasSuffix(text, "coverage: structural-only\n") || strings.Contains(text, "REF-") ||
		!strings.HasPrefix(wire, `{"cliContract":"ic02-cli-4"`) || strings.Contains(wire, "references") {
		t.Fatalf("%d %q %q", code, text, wire)
	}
	// A project whose only faults are references is valid under --project.
	tr := refTree(t)
	tr["plans/AIP-002.md"] = storyText(t, "AIP-002", []string{"AIP-404"}, "docs/rfcs/AIP_RFC_v1.0.md")
	root = build(t, tr)
	if _, code := runIn(t, root, "validate", "--project"); code != 0 {
		t.Fatal("--project rejected a reference-only fault")
	}
	if d, code := refsJSON(t, root); code != 4 || d.Result != "rejected" || d.Summary.Rejected != 0 || d.References.Result != refgraph.ResultInconsistent {
		t.Fatalf("%d %+v", code, d)
	}
}

func TestReferencesFileSystem(t *testing.T) {
	withSpecs := func(t *testing.T, tr tree, specs ...string) tree {
		tr["plans/AIP-002.md"] = storyText(t, "AIP-002", nil, specs...)
		return tr
	}
	t.Run("link on the path (D4.4)", func(t *testing.T) {
		tr := withSpecs(t, refTree(t), "linked/x.md")
		tr["target/x.md"] = "# x\n"
		root := build(t, tr)
		dirLink(t, filepath.Join(root, "linked"), filepath.Join(root, "target"))
		d, code := refsJSON(t, root)
		want := []string{"error REF-PATH-LINK plans/AIP-002.md /specifications/0 linked/x.md"}
		if code != 4 || strings.Join(refCodes(d), "|") != strings.Join(want, "|") {
			t.Fatalf("%d %q", code, refCodes(d))
		}
	})
	t.Run("file symlink (D4.4)", func(t *testing.T) {
		// A .txt name, so the walk only skips the link (a linked .md candidate is also PROJECT-ENTRY-REJECTED).
		tr := withSpecs(t, refTree(t), "docs/alias.txt")
		root := build(t, tr)
		if err := os.Symlink(filepath.Join(root, "docs", "spec", "api.md"), filepath.Join(root, "docs", "alias.txt")); err != nil {
			t.Skipf("symlink not available on this host: %v", err) // Windows without the privilege
		}
		d, code := refsJSON(t, root)
		if code != 4 || len(d.References.Findings) != 1 || d.References.Findings[0].Code != refgraph.CodePathLink {
			t.Fatalf("%d %q", code, refCodes(d))
		}
	})
	t.Run("case mismatch on any file system (D4.5)", func(t *testing.T) {
		root := build(t, withSpecs(t, refTree(t), "Docs/rfcs/AIP_RFC_v1.0.md", "docs/RFCS/AIP_RFC_v1.0.md", "docs/rfcs/aip_rfc_v1.0.md"))
		d, code := refsJSON(t, root)
		want := []string{
			"error REF-PATH-CASE-MISMATCH plans/AIP-002.md /specifications/0 Docs/rfcs/AIP_RFC_v1.0.md",
			"error REF-REFERENCE-CASE-COLLISION plans/AIP-002.md /specifications/0 Docs/rfcs/AIP_RFC_v1.0.md",
			"error REF-PATH-CASE-MISMATCH plans/AIP-002.md /specifications/1 docs/RFCS/AIP_RFC_v1.0.md",
			"error REF-REFERENCE-CASE-COLLISION plans/AIP-002.md /specifications/1 docs/RFCS/AIP_RFC_v1.0.md",
			"error REF-PATH-CASE-MISMATCH plans/AIP-002.md /specifications/2 docs/rfcs/aip_rfc_v1.0.md",
			"error REF-REFERENCE-CASE-COLLISION plans/AIP-002.md /specifications/2 docs/rfcs/aip_rfc_v1.0.md",
			"error REF-REFERENCE-CASE-COLLISION plans/AIP-003.md /specifications/0 docs/rfcs/AIP_RFC_v1.0.md",
		}
		if code != 4 || strings.Join(refCodes(d), "|") != strings.Join(want, "|") {
			t.Fatalf("%d\n got %q\nwant %q", code, refCodes(d), want)
		}
	})
	t.Run("sibling case collision (D4.5)", func(t *testing.T) {
		tr := withSpecs(t, refTree(t), "notes/a.txt")
		tr["notes/a.txt"] = "a\n"
		root := build(t, tr)
		if err := os.WriteFile(filepath.Join(root, "notes", "A.txt"), []byte("b\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		entries, _ := os.ReadDir(filepath.Join(root, "notes"))
		if len(entries) != 2 {
			t.Skip("case-insensitive file system: two names differing only by case cannot coexist")
		}
		d, _ := refsJSON(t, root)
		if len(d.References.Findings) != 1 || d.References.Findings[0].Code != refgraph.CodePathCaseCollision {
			t.Fatalf("%q", refCodes(d))
		}
	})
	t.Run("directory, missing, file used as directory (D4.6)", func(t *testing.T) {
		root := build(t, withSpecs(t, refTree(t), "docs/spec", "docs/none.md", "docs/spec/api.md/x"))
		d, code := refsJSON(t, root)
		want := []string{"error REF-TARGET-NOT-FILE plans/AIP-002.md /specifications/0 docs/spec",
			"error REF-TARGET-MISSING plans/AIP-002.md /specifications/1 docs/none.md",
			"error REF-TARGET-MISSING plans/AIP-002.md /specifications/2 docs/spec/api.md/x"}
		if code != 4 || strings.Join(refCodes(d), "|") != strings.Join(want, "|") {
			t.Fatalf("%d %q", code, refCodes(d))
		}
	})
	t.Run("nested project and VCS boundary are undefined by contract", func(t *testing.T) {
		tr := withSpecs(t, refTree(t), "vendor/x.md", "module/y.md")
		tr["vendor/aip.yaml"], tr["vendor/x.md"], tr["module/y.md"] = "", "# x\n", "# y\n"
		root := build(t, tr)
		if err := os.Mkdir(filepath.Join(root, "module", ".git"), 0o700); err != nil {
			t.Fatal(err)
		}
		d, code := refsJSON(t, root)
		want := []string{"error REF-UNDEFINED-BY-CONTRACT plans/AIP-002.md /specifications/0 vendor/x.md nested-project-boundary",
			"error REF-UNDEFINED-BY-CONTRACT plans/AIP-002.md /specifications/1 module/y.md vcs-boundary"}
		if code != 4 || strings.Join(refCodes(d), "|") != strings.Join(want, "|") {
			t.Fatalf("%d %q", code, refCodes(d))
		}
	})
	t.Run("targets are never opened", func(t *testing.T) {
		// The walk itself opens every .md and .yaml candidate; beyond what validate --project opens,
		// --references may open directories only (for listing), never a file.
		tr := withSpecs(t, refTree(t), "docs/blob.bin", "docs/notes.txt")
		tr["docs/blob.bin"], tr["docs/notes.txt"] = "\x00", "n\n"
		root := build(t, tr)
		opens := func(args ...string) map[string]bool {
			d := defaultDeps()
			seen := map[string]bool{}
			d.beforeOpen = func(p string) { seen[filepath.Clean(p)] = true }
			if _, code := runInWith(t, d, root, args...); code != 0 {
				t.Fatalf("%q: %d", args, code)
			}
			return seen
		}
		// Every directory the resolver lists here was already listed by the walk, so the sets of opened
		// paths are equal: --references opens nothing validate --project does not. Targets are only
		// Lstat'ed (invisible to beforeOpen), never opened, by construction of rootResolver.
		base, refs := opens("validate", "--project"), opens("validate", "--project", "--references")
		if len(base) == 0 || len(refs) != len(base) {
			t.Fatalf("opened %d paths with --references, %d without", len(refs), len(base))
		}
		for p := range refs {
			if !base[p] {
				t.Fatalf("--references opened %s", p)
			}
		}
		for _, target := range []string{"blob.bin", "notes.txt"} {
			for p := range refs {
				if strings.HasSuffix(p, target) {
					t.Fatalf("reference target opened: %s", p)
				}
			}
		}
	})
	t.Run("listing bound shared with the walk (H8 entries)", func(t *testing.T) {
		root := build(t, refTree(t))
		// Large enough for the walk, too small for the resolver's own listings afterwards.
		got := ""
		for n := 10; n < 60 && got == ""; n++ {
			l := projectLimits
			l.entries = n
			out, code := runInWith(t, withLimits(l), root, "validate", "--project", "--references")
			if code == 4 && strings.Contains(out, "REF-LIMIT-ENTRIES") {
				got = out
			}
		}
		if got == "" {
			t.Fatal("no entries bound produced REF-LIMIT-ENTRIES")
		}
	})
}

func TestReferencesGrammarAndHelp(t *testing.T) {
	helpWire := func(contract string) string {
		b, _ := json.Marshal(referencesHelp)
		return `{"cliContract":"` + contract + `","command":"help","ok":true,"data":{"topic":"validate-references","text":` + string(b) + `},"error":null}` + "\n"
	}
	runGolden(t, []string{"validate", "--project", "--references", "--help"}, 0, referencesHelp)
	runGolden(t, []string{"--json", "validate", "--project", "--references", "--help"}, 0, helpWire(contractReferences))
	// help validate and validate --help keep their ic02-cli-4 bytes.
	runGolden(t, []string{"help", "validate"}, 0, validateHelp)
	for _, a := range [][]string{
		{"validate", "--references"}, {"validate", "--references", "--project"}, {"validate", "--project", "--references", "x"},
		{"validate", "--project", "--references", "--references"}, {"validate", "--project", "--", "--references"},
		{"validate", "--project", "--References"}, {"help", "validate-references"}, {"validate", "--project", "--references", "--help", "x"},
		{"validate", "x.md", "--references"}, {"--references"},
	} {
		runGolden(t, a, 2, gInvalidText)
		if !containsString(a, "--") {
			runGolden(t, append([]string{"--json"}, a...), 2, gEnv("null", "null", gInvalidErr))
		}
	}
}

func TestReferencesInternalFailures(t *testing.T) {
	d := defaultDeps()
	// A failed stdout write keeps the invocation's contract in the output_error envelope.
	d.references = func(*deps) (referencesData, error) {
		root := "r"
		return referencesData{projectData: projectData{Coverage: coverageReferences, Scope: "project", Root: &root, ShadowedRoots: []string{},
			Result: "valid", Files: []projectFile{}, Project: []projectNote{}},
			References: referencesBlock{Result: refgraph.ResultConsistent, Edges: []refgraph.Edge{}, Findings: []refgraph.Finding{}, NotAssessed: notAssessed}}, nil
	}
	for _, asJSON := range []bool{false, true} {
		args := []string{"validate", "--project", "--references"}
		if asJSON {
			args = append([]string{"--json"}, args...)
		}
		var errOut strings.Builder
		if code := d.run(args, &failingWriter{}, &errOut); code != 1 {
			t.Fatalf("%q: exit %d", args, code)
		}
		want := "aip: output_error: Unable to write CLI output.\nCheck the output destination.\n"
		if asJSON {
			want = `{"cliContract":"ic02-cli-5","command":null,"ok":false,"data":null,"error":` + gOutputErr + "}\n"
		}
		if errOut.String() != want {
			t.Fatalf("%q: %q", args, errOut.String())
		}
	}
	wire := `{"cliContract":"ic02-cli-5","command":null,"ok":false,"data":null,"error":` + gInternalErr + "}\n"
	d.references = func(*deps) (referencesData, error) { return referencesData{}, errInternal }
	runGoldenWith(t, d, []string{"validate", "--project", "--references"}, 1, gInternalText)
	runGoldenWith(t, d, []string{"--json", "validate", "--project", "--references"}, 1, wire)
	// Results that break their own invariants are internal failures, never success.
	good := func() referencesData {
		root := "r"
		return referencesData{projectData: projectData{Coverage: coverageReferences, Scope: "project", Root: &root, ShadowedRoots: []string{},
			Result: "valid", Files: []projectFile{}, Project: []projectNote{}},
			References: referencesBlock{Result: refgraph.ResultConsistent, Edges: []refgraph.Edge{}, Findings: []refgraph.Finding{}, NotAssessed: notAssessed}}
	}
	d.references = func(*deps) (referencesData, error) { return good(), nil }
	runGoldenWith(t, d, []string{"validate", "--project", "--references"}, 0, "aip validate --project --references: valid\nroot: r\nsummary: valid=0 rejected=0 errors=0 notices=0\nreferences: consistent\nreferences summary: edges=0 resolved=0 not_resolved=0 rejected=0 errors=0 notices=0\ncoverage: structural-and-references\nnot assessed: lifecycle, dependency-satisfaction, authority, closure, policy-trust, issue-content\n")
	for i, broken := range []func(*referencesData){
		func(x *referencesData) { x.Coverage = "structural-only" },
		func(x *referencesData) { x.References.Result = "inconsistent" },
		func(x *referencesData) { x.References.Result = "maybe" },
		func(x *referencesData) { x.References.Edges = nil },
		func(x *referencesData) { x.References.Findings = nil },
		func(x *referencesData) { x.References.NotAssessed = nil },
		func(x *referencesData) { x.References.Summary.Errors = 1 },
		func(x *referencesData) { x.Root = nil },
		func(x *referencesData) { x.Files = nil },
		func(x *referencesData) { x.Result = "" },
	} {
		d.references = func(*deps) (referencesData, error) { x := good(); broken(&x); return x, nil }
		var out, errOut strings.Builder
		if code := d.run([]string{"validate", "--project", "--references"}, &out, &errOut); code != 1 || out.Len() != 0 {
			t.Fatalf("case %d: exit %d %q", i, code, out.String())
		}
	}
}

// TestReferencesDeterministic: two runs and two roots holding the same tree give the same JSON once
// the root is masked.
func TestReferencesDeterministic(t *testing.T) {
	tr := r3Tree(t)
	a, b := build(t, tr), build(t, tr)
	outA, _ := runIn(t, a, "--json", "validate", "--project", "--references")
	outA2, _ := runIn(t, a, "--json", "validate", "--project", "--references")
	outB, _ := runIn(t, b, "--json", "validate", "--project", "--references")
	mask := func(s, root string) string { return strings.ReplaceAll(s, jsonString(root), "<ROOT>") }
	if outA != outA2 || mask(outA, a) != mask(outB, b) {
		t.Fatal("nondeterministic")
	}
	if runtime.GOOS == "windows" && strings.Contains(outA, `\\`) && !strings.Contains(outA, jsonString(a)) {
		t.Fatal("unexpected backslash outside the root")
	}
}
