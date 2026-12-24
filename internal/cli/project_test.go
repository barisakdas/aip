package cli

// Project-level validate (IC-02 revision 3, ic02-cli-4): the §5.3 goldens, one tree per §3.2 and
// §3.3 row and §5.5 code, the §6 bounds at value and value+1, links and junctions, swaps through
// the beforeOpen hook, determinism across runs and roots, S6/S7 differential replay and the no-write tripwire.
// Trees are built at test time; a nested .git, links and case collisions cannot be committed.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/barisakdas/aip/internal/structural"
)

// tree maps a slash path to content; a path ending in "/" is a directory.
type tree map[string]string

func fixture(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// G2 exercises a legacy record without schemaVersion, independently of private plans.
func legacyStory(t testing.TB) string {
	t.Helper()
	return strings.Replace(fixture(t, "valid-story.md"), "schemaVersion: aip-story-1\n", "", 1)
}

// build makes a hermetic project root: a .git directory stops the shadow search at the root.
func build(t testing.TB, tr tree) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	fill(t, root, tr)
	return root
}

func fill(t testing.TB, root string, tr tree) {
	t.Helper()
	paths := make([]string, 0, len(tr))
	for p := range tr {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		abs := filepath.Join(root, filepath.FromSlash(p))
		if strings.HasSuffix(p, "/") {
			if err := os.MkdirAll(abs, 0o700); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(tr[p]), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// dirLink makes link a link to the directory target: a junction on Windows (no privilege needed),
// a symlink elsewhere.
func dirLink(t testing.TB, link, target string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J: %v: %s", err, out)
		}
		return
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// withWD returns a copy of d whose discovery starts at wd.
func withWD(d *deps, wd string) *deps {
	c := *d
	c.wd = func() (string, error) { return wd, nil }
	return &c
}

// withLimits returns the default dependencies with the walk limits l.
func withLimits(l walkLimits) *deps {
	d := defaultDeps()
	d.limits = l
	return d
}

// runIn runs aip in wd and checks the stream rules for exits 0 and 4.
func runIn(t testing.TB, wd string, args ...string) (string, int) {
	t.Helper()
	return runInWith(t, defaultDeps(), wd, args...)
}

// runInWith is runIn with the test's own dependencies; d itself is not changed.
func runInWith(t testing.TB, d *deps, wd string, args ...string) (string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := withWD(d, wd).run(args, &out, &errOut)
	if (code != 0 && code != 4) || errOut.Len() != 0 {
		t.Fatalf("%q: exit %d stderr %q", args, code, errOut.String())
	}
	return out.String(), code
}

type projectOutput struct {
	Contract string       `json:"cliContract"`
	Command  string       `json:"command"`
	OK       bool         `json:"ok"`
	Data     *projectData `json:"data"`
	Error    *diagnostic  `json:"error"`
}

func project(t testing.TB, wd string) (projectData, int) {
	t.Helper()
	return projectWith(t, defaultDeps(), wd)
}

// projectWith is project with the test's own dependencies; d itself is not changed.
func projectWith(t testing.TB, d *deps, wd string) (projectData, int) {
	t.Helper()
	out, code := runInWith(t, d, wd, "--json", "validate", "--project")
	var o projectOutput
	if err := json.Unmarshal([]byte(out), &o); err != nil || o.Data == nil {
		t.Fatalf("output %q: %v", out, err)
	}
	if o.Contract != "ic02-cli-4" || o.Command != "validate" || o.OK != (code == 0) || (o.Error == nil) != (code == 0) || (o.Data.Result == "valid") != (code == 0) {
		t.Fatalf("envelope %q", out)
	}
	return *o.Data, code
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

// expand substitutes the root placeholder in its text or JSON-escaped form.
func expand(golden, root string, asJSON bool) string {
	if asJSON {
		root = jsonString(root)
	}
	return strings.ReplaceAll(golden, "<ROOT>", root)
}

const (
	g1Text = "aip validate --project: valid\nroot: <ROOT>\nfile valid project-config aip.yaml\nfile valid required-check checks/build.yaml\nfile valid story stories/S-001.md\nsummary: valid=3 rejected=0 errors=0 notices=0\ncoverage: structural-only\n"
	g1JSON = `{"cliContract":"ic02-cli-4","command":"validate","ok":true,"data":{"coverage":"structural-only","scope":"project","root":"<ROOT>","shadowedRoots":[],"result":"valid","summary":{"valid":3,"rejected":0,"errors":0,"notices":0},"files":[{"path":"aip.yaml","family":"project-config","result":"valid","diagnostics":[]},{"path":"checks/build.yaml","family":"required-check","result":"valid","diagnostics":[]},{"path":"stories/S-001.md","family":"story","result":"valid","diagnostics":[]}],"project":[]},"error":null}` + "\n"
	g2Text = "aip validate --project: rejected\nresult: rejected\nroot: <ROOT>\nfile valid project-config aip.yaml\nfile unsupported-version - plans/AIP-004.md\n  SCHEMA-VERSION-UNSUPPORTED /schemaVersion\nfile schema-invalid story stories/S-002.md\n  SCHEMA-KEYWORD required\nerror PROJECT-ENTRY-REJECTED docs/linked.md\nnotice PROJECT-NESTED-PROJECT sub\nsummary: valid=1 rejected=2 errors=1 notices=1\ncoverage: structural-only\n"
	g2JSON = `{"cliContract":"ic02-cli-4","command":"validate","ok":false,"data":{"coverage":"structural-only","scope":"project","root":"<ROOT>","shadowedRoots":[],"result":"rejected","summary":{"valid":1,"rejected":2,"errors":1,"notices":1},"files":[{"path":"aip.yaml","family":"project-config","result":"valid","diagnostics":[]},{"path":"plans/AIP-004.md","family":null,"result":"unsupported-version","diagnostics":[{"code":"SCHEMA-VERSION-UNSUPPORTED","location":"/schemaVersion"}]},{"path":"stories/S-002.md","family":"story","result":"schema-invalid","diagnostics":[{"code":"SCHEMA-KEYWORD","location":"required"}]}],"project":[{"code":"PROJECT-ENTRY-REJECTED","severity":"error","path":"docs/linked.md"},{"code":"PROJECT-NESTED-PROJECT","severity":"notice","path":"sub"}]},"error":{"code":"validation_failed","message":"Input was rejected.","hint":"Fix the reported diagnostics."}}` + "\n"
	g3Text = "aip validate --project: rejected\nresult: project-config-missing\nerror PROJECT-CONFIG-MISSING\nsummary: valid=0 rejected=0 errors=1 notices=0\ncoverage: structural-only\n"
	g3JSON = `{"cliContract":"ic02-cli-4","command":"validate","ok":false,"data":{"coverage":"structural-only","scope":"project","root":null,"shadowedRoots":[],"result":"project-config-missing","summary":{"valid":0,"rejected":0,"errors":1,"notices":0},"files":[],"project":[{"code":"PROJECT-CONFIG-MISSING","severity":"error","path":""}]},"error":{"code":"validation_failed","message":"Input was rejected.","hint":"Fix the reported diagnostics."}}` + "\n"
	g4Text = "aip validate --project: rejected\nresult: project-limit-exceeded\nroot: <ROOT>\nerror PROJECT-LIMIT-ENTRIES\nsummary: valid=0 rejected=0 errors=1 notices=0\ncoverage: structural-only\n"
)

func g1Tree(t testing.TB) tree {
	return tree{
		"aip.yaml":          fixture(t, "valid-project-config.yaml"),
		"checks/build.yaml": fixture(t, "valid-required-check.yaml"),
		"stories/S-001.md":  fixture(t, "valid-story.md"),
		"README.md":         "# Demo\n",
	}
}

func g2Root(t testing.TB) string {
	story := fixture(t, "valid-story.md")
	if !strings.Contains(story, "status: new\n") {
		t.Fatal("valid-story.md has no status line")
	}
	root := build(t, tree{
		"aip.yaml":         fixture(t, "valid-project-config.yaml"),
		"plans/AIP-004.md": legacyStory(t),
		"stories/S-002.md": strings.Replace(story, "status: new\n", "", 1),
		"docs/":            "",
		"target/":          "",
		"sub/aip.yaml":     "",
	})
	dirLink(t, filepath.Join(root, "docs", "linked.md"), filepath.Join(root, "target"))
	return root
}

// checkGolden compares text and JSON bytes, with --json in every accepted position, twice.
func checkGolden(t *testing.T, wd, root string, exit int, text, wire string) {
	t.Helper()
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"validate", "--project"}, expand(text, root, false)},
		{[]string{"validate", "--project", "--"}, expand(text, root, false)},
		{[]string{"--json", "validate", "--project"}, expand(wire, root, true)},
		{[]string{"validate", "--json", "--project"}, expand(wire, root, true)},
		{[]string{"validate", "--project", "--json"}, expand(wire, root, true)},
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

func TestProjectGoldens(t *testing.T) {
	t.Run("G1 valid", func(t *testing.T) {
		root := build(t, g1Tree(t))
		checkGolden(t, root, root, 0, g1Text, g1JSON)
		checkGolden(t, filepath.Join(root, "stories"), root, 0, g1Text, g1JSON) // discovered upward
	})
	t.Run("G2 rejected", func(t *testing.T) {
		root := g2Root(t)
		checkGolden(t, root, root, 4, g2Text, g2JSON)
	})
	t.Run("G3 config missing", func(t *testing.T) {
		root := build(t, tree{})
		checkGolden(t, root, root, 4, g3Text, g3JSON)
	})
	t.Run("G4 limit exceeded", func(t *testing.T) {
		root := build(t, g1Tree(t)) // the root lists .git, README.md, aip.yaml, checks, stories
		l := projectLimits
		l.entries = 4
		got, code := runInWith(t, withLimits(l), root, "validate", "--project")
		if want := expand(g4Text, root, false); code != 4 || got != want {
			t.Fatalf("exit %d\n got  %q\n want %q", code, got, want)
		}
	})
}

// TestProjectRootEscaping: a root holding "&" and a space prints raw in text and JSON-escaped
// (encoding/json HTML escaping) in JSON; the same tree at two roots gives identical bytes after
// substitution.
func TestProjectRootEscaping(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	amp := string([]byte{'\\', 'u', '0', '0', '2', '6'})
	var outputs []string
	for _, name := range []string{"a & b", "plain"} {
		root := filepath.Join(base, name)
		if err := os.MkdirAll(filepath.Join(root, ".git"), 0o700); err != nil {
			t.Fatal(err)
		}
		fill(t, root, g1Tree(t))
		checkGolden(t, root, root, 0, g1Text, g1JSON)
		out, _ := runIn(t, root, "--json", "validate", "--project")
		if name == "a & b" && !strings.Contains(out, "a "+amp+" b") {
			t.Fatalf("root not escaped: %q", out)
		}
		outputs = append(outputs, strings.ReplaceAll(out, jsonString(root), "<ROOT>"))
	}
	if outputs[0] != outputs[1] {
		t.Fatalf("outputs differ across roots:\n%q\n%q", outputs[0], outputs[1])
	}
}

func notes(d projectData) []string {
	var out []string
	for _, n := range d.Project {
		out = append(out, n.Severity+" "+n.Code+" "+n.Path)
	}
	return out
}

func files(d projectData) []string {
	var out []string
	for _, f := range d.Files {
		out = append(out, f.Result+" "+f.Path)
	}
	return out
}

func expectProject(t *testing.T, d projectData, result string, wantFiles, wantNotes []string) {
	t.Helper()
	if d.Result != result || !reflect.DeepEqual(files(d), wantFiles) || !reflect.DeepEqual(notes(d), wantNotes) {
		t.Fatalf("result %q files %q notes %q\nwant %q files %q notes %q", d.Result, files(d), notes(d), result, wantFiles, wantNotes)
	}
}

// caseSensitive reports whether dir distinguishes names that differ only in case.
func caseSensitive(t *testing.T, dir string) bool {
	t.Helper()
	fill(t, dir, tree{"probe": "a", "PROBE": "b"})
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if strings.EqualFold(e.Name(), "probe") {
			n++
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	return n == 2
}

// TestProjectDiscovery covers every §3.2 row.
func TestProjectDiscovery(t *testing.T) {
	cfg := fixture(t, "valid-project-config.yaml")
	okFiles := []string{"valid aip.yaml"}

	t.Run("case variant only", func(t *testing.T) {
		root := build(t, tree{"AIP.yaml": cfg})
		d, _ := project(t, root)
		expectProject(t, d, "project-config-unusable", nil, []string{"error PROJECT-CONFIG-CASE "})
		if d.Root == nil || *d.Root != root {
			t.Fatalf("root %v", d.Root)
		}
	})
	t.Run("case collision", func(t *testing.T) {
		root := build(t, tree{})
		if !caseSensitive(t, root) {
			t.Skip("case-insensitive filesystem; recorded not_run")
		}
		fill(t, root, tree{"aip.yaml": cfg, "AIP.yaml": cfg})
		d, _ := project(t, root)
		expectProject(t, d, "project-config-unusable", nil, []string{"error PROJECT-CONFIG-CASE "})
	})
	t.Run("directory", func(t *testing.T) {
		root := build(t, tree{"aip.yaml/": ""})
		d, _ := project(t, root)
		expectProject(t, d, "project-config-unusable", nil, []string{"error PROJECT-CONFIG-NOT-REGULAR "})
	})
	t.Run("link", func(t *testing.T) {
		root := build(t, tree{"target/": ""})
		dirLink(t, filepath.Join(root, "aip.yaml"), filepath.Join(root, "target"))
		d, _ := project(t, root)
		expectProject(t, d, "project-config-unusable", nil, []string{"error PROJECT-CONFIG-LINK "})
	})
	t.Run("missing stops at VCS file", func(t *testing.T) {
		outer := build(t, tree{"aip.yaml": cfg})
		inner := filepath.Join(outer, "wt")
		fill(t, inner, tree{".git": "gitdir: elsewhere\n", "a/": ""})
		d, _ := project(t, filepath.Join(inner, "a"))
		expectProject(t, d, "project-config-missing", nil, []string{"error PROJECT-CONFIG-MISSING "})
		if d.Root != nil {
			t.Fatal("root reported for a missing config")
		}
	})
	t.Run("shadowed", func(t *testing.T) {
		outer := build(t, tree{"aip.yaml": cfg, "inner/aip.yaml": cfg})
		inner := filepath.Join(outer, "inner")
		d, _ := project(t, inner)
		expectProject(t, d, "valid", okFiles, []string{"notice PROJECT-CONFIG-SHADOWED "})
		if !reflect.DeepEqual(d.ShadowedRoots, []string{outer}) || *d.Root != inner {
			t.Fatalf("root %q shadowed %q", *d.Root, d.ShadowedRoots)
		}
		out, _ := runIn(t, inner, "validate", "--project")
		if !strings.Contains(out, "\nshadowed: "+outer+"\n") {
			t.Fatalf("text %q", out)
		}
		// A root that is itself a VCS boundary is never shadowed.
		fill(t, inner, tree{".git/": ""})
		d, _ = project(t, inner)
		expectProject(t, d, "valid", okFiles, nil)
	})
	t.Run("legacy locations", func(t *testing.T) {
		root := build(t, tree{"aip.yaml": cfg, ".ai/config.yaml": "x: [", ".ai/project.yaml": "schemaVersion: aip-x\n"})
		d, _ := project(t, root)
		expectProject(t, d, "valid", okFiles, []string{"notice PROJECT-LEGACY-CONFIG-IGNORED .ai/config.yaml", "notice PROJECT-LEGACY-CONFIG-IGNORED .ai/project.yaml"})
	})
	t.Run("working directory unreadable", func(t *testing.T) {
		d := defaultDeps()
		d.wd = func() (string, error) { return "", errors.New("injected") }
		var out, errOut bytes.Buffer
		if code := d.run([]string{"validate", "--project"}, &out, &errOut); code != 4 || out.String() != "aip validate --project: rejected\nresult: project-root-unusable\nerror PROJECT-ROOT-UNREADABLE\nsummary: valid=0 rejected=0 errors=1 notices=0\ncoverage: structural-only\n" {
			t.Fatalf("exit %d %q", code, out.String())
		}
	})
}

func TestProjectReportable(t *testing.T) {
	r := func(code int) string { return string(rune(code)) }
	for s, want := range map[string]bool{
		`C:\Users\a & b`: true, "/home/x y": true, "/tmp/" + r(0xe7): true,
		"/tmp/a\nb": false, "/tmp/a\tb": false, "/tmp/" + r(0x7f): false, "/tmp/" + r(0x85): false,
		"/tmp/" + r(0x2028): false, "/tmp/" + r(0x2029): false, "/tmp/\xff": false,
	} {
		if reportable(s) != want {
			t.Fatalf("reportable(%q) != %v", s, want)
		}
	}
}

// TestProjectWalkRows covers every §3.3 row that every filesystem supports.
func TestProjectWalkRows(t *testing.T) {
	cfg := fixture(t, "valid-project-config.yaml")
	story := fixture(t, "valid-story.md")
	spec := fixture(t, "valid-specification-reference.yml")
	long := strings.Repeat("a", 60) + "/" + strings.Repeat("b", 60) + "/" + strings.Repeat("c", 60) + "/" + strings.Repeat("d", 60) + ".md"
	root := build(t, tree{
		"aip.yaml":                    cfg,
		"stories/S-001.md":            story,
		"stories/notes.md":            "no front matter\n",
		"specs/ref.yml":               spec,
		"specs/ci.yaml":               "name: build\non: push\n",
		"specs/anchored.yaml":         "a: &x 1\nb: *x\n",
		"specs/future.yaml":           "schemaVersion: aip-story-9\n",
		"specs/project.yaml":          cfg,
		"bad dir/S-002.md":            story,
		"other bad/S-003.md":          story,
		"x y.md":                      story,
		"vendored/.git":               "gitdir: x\n",
		"vendored/S-004.md":           story,
		"nested/AIP.yaml":             "",
		"nested/S-005.md":             story,
		"plain.txt":                   "ignored\n",
		"empty.md":                    "",
		long:                          story,
		"target/":                     "",
		"CON0.md/S-006.md":            story, // a directory with a candidate suffix is walked
		"deep/a/b/c/d/e/f/g/S-007.md": story,
	})
	dirLink(t, filepath.Join(root, "linkdir"), filepath.Join(root, "target"))
	d, _ := project(t, root)
	expectProject(t, d, "rejected",
		[]string{
			"valid CON0.md/S-006.md", "valid aip.yaml", "valid deep/a/b/c/d/e/f/g/S-007.md",
			"unsupported-version specs/future.yaml", "form-mismatch specs/project.yaml", "valid specs/ref.yml", "valid stories/S-001.md",
		},
		[]string{
			"error PROJECT-PATH-NONPORTABLE .",
			"error PROJECT-PATH-NONPORTABLE " + long[:strings.LastIndex(long, "/")],
			"notice PROJECT-DIR-NONPORTABLE .",
			"notice PROJECT-ENTRY-SKIPPED linkdir",
			"notice PROJECT-NESTED-PROJECT nested",
			"notice PROJECT-YAML-UNCLASSIFIED specs/anchored.yaml",
			"notice PROJECT-VCS-BOUNDARY vendored",
		})
}

func TestProjectLinksAndCollisions(t *testing.T) {
	cfg := fixture(t, "valid-project-config.yaml")
	story := fixture(t, "valid-story.md")
	t.Run("file symlink", func(t *testing.T) {
		root := build(t, tree{"aip.yaml": cfg, "real.md": story})
		if err := os.Symlink(filepath.Join(root, "real.md"), filepath.Join(root, "link.md")); err != nil {
			t.Skipf("file symlink unavailable (%v); recorded not_run", err)
		}
		if err := os.Symlink(filepath.Join(root, "real.md"), filepath.Join(root, "link")); err != nil {
			t.Fatal(err)
		}
		d, _ := project(t, root)
		expectProject(t, d, "rejected", []string{"valid aip.yaml", "valid real.md"}, []string{"error PROJECT-ENTRY-REJECTED link.md", "notice PROJECT-ENTRY-SKIPPED link"})
	})
	t.Run("hard link", func(t *testing.T) {
		root := build(t, tree{"aip.yaml": cfg, "a.md": story, "c.md": story})
		if err := os.Link(filepath.Join(root, "a.md"), filepath.Join(root, "b.md")); err != nil {
			t.Skipf("hard link unavailable (%v); recorded not_run", err)
		}
		d, _ := project(t, root)
		expectProject(t, d, "rejected", []string{"valid aip.yaml", "valid c.md"}, []string{"error PROJECT-HARDLINK-REJECTED a.md", "error PROJECT-HARDLINK-REJECTED b.md"})
	})
	t.Run("hard-linked aip.yaml", func(t *testing.T) {
		root := build(t, tree{"aip.yaml": cfg})
		if err := os.Link(filepath.Join(root, "aip.yaml"), filepath.Join(root, "copy.txt")); err != nil {
			t.Skipf("hard link unavailable (%v); recorded not_run", err)
		}
		d, _ := project(t, root)
		expectProject(t, d, "rejected", nil, []string{"error PROJECT-HARDLINK-REJECTED aip.yaml"})
	})
	t.Run("case collision", func(t *testing.T) {
		root := build(t, tree{"aip.yaml": cfg})
		if !caseSensitive(t, root) {
			t.Skip("case-insensitive filesystem; recorded not_run")
		}
		fill(t, root, tree{"S.md": story, "s.md": story, "Docs/": "", "docs/": "", "N.txt": "", "n.txt": ""})
		d, _ := project(t, root)
		expectProject(t, d, "rejected", []string{"valid aip.yaml"}, []string{
			"error PROJECT-CASE-COLLISION Docs", "error PROJECT-CASE-COLLISION S.md",
			"error PROJECT-CASE-COLLISION docs", "error PROJECT-CASE-COLLISION s.md",
		})
	})
}

// Keep the original object alive outside the walked tree. Unlinking it first
// permits immediate inode reuse on overlayfs, so the fixture might not swap
// identities at all. Identical contents deliberately rule out byte comparisons.
func parkOriginal(t *testing.T, path string) {
	t.Helper()
	if err := os.Rename(path, filepath.Join(t.TempDir(), "original")); err != nil {
		t.Fatal(err)
	}
}

// TestProjectSwap replaces a file and a directory between the Lstat and the open.
func TestProjectSwap(t *testing.T) {
	cfg := fixture(t, "valid-project-config.yaml")
	story := fixture(t, "valid-story.md")
	root := build(t, tree{"aip.yaml": cfg, "a/S-001.md": story, "b/S-002.md": story})
	file, dir := filepath.Join(root, "a", "S-001.md"), filepath.Join(root, "b")
	swapped := map[string]bool{}
	d := defaultDeps()
	d.beforeOpen = func(p string) {
		if (p == file || p == dir) && !swapped[p] {
			swapped[p] = true
			parkOriginal(t, p)
			if p == dir {
				fill(t, root, tree{"b/S-002.md": story})
			} else {
				fill(t, root, tree{"a/S-001.md": story})
			}
		}
	}
	got, _ := projectWith(t, d, root)
	expectProject(t, got, "rejected", []string{"input-unreadable a/S-001.md", "valid aip.yaml"}, []string{"error PROJECT-ENTRY-REJECTED b"})
}

// TestSingleFileSwap: single-file validate refuses a file replaced between its stat and its open
// (the pinIdentity fix applies to openRegular too).
func TestSingleFileSwap(t *testing.T) {
	story := fixture(t, "valid-story.md")
	path := writeInput(t, t.TempDir(), "s.md", []byte(story))
	d := defaultDeps()
	d.beforeOpen = func(p string) {
		if p == path {
			parkOriginal(t, p)
			if err := os.WriteFile(p, []byte(story), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got, code := validateJSONWith(t, d, path); code != 4 || got.Result != "input-unreadable" {
		t.Fatalf("exit %d %+v", code, got)
	}
}

// TestProjectParentSwap: a directory already listed is replaced by a link to a directory outside
// the root before its next child is opened. The child must not be read through the link (review
// 2026-12-08 M1); with plain path opens, Lstat and Open both follow the link and agree.
func TestProjectParentSwap(t *testing.T) {
	cfg := fixture(t, "valid-project-config.yaml")
	story := fixture(t, "valid-story.md")
	root := build(t, tree{"aip.yaml": cfg, "sub/a.md": story, "sub/x.md": story})
	outside := t.TempDir()
	fill(t, outside, tree{"x.md": story})
	sub, first := filepath.Join(root, "sub"), filepath.Join(root, "sub", "a.md")
	d := defaultDeps()
	d.beforeOpen = func(p string) {
		if p == first {
			if err := os.Rename(sub, sub+"-old"); err != nil {
				t.Fatal(err)
			}
			dirLink(t, sub, outside)
		}
	}
	got, _ := projectWith(t, d, root)
	expectProject(t, got, "rejected", []string{"valid aip.yaml", "input-unreadable sub/a.md", "input-unreadable sub/x.md"}, nil)
}

// TestProjectLinkSwap: a candidate replaced by a file symlink between its Lstat and its open is
// refused.
func TestProjectLinkSwap(t *testing.T) {
	cfg := fixture(t, "valid-project-config.yaml")
	story := fixture(t, "valid-story.md")
	root := build(t, tree{"aip.yaml": cfg, "a.md": story, "real/b.md": story})
	path := filepath.Join(root, "a.md")
	probe := filepath.Join(t.TempDir(), "probe")
	if err := os.Symlink(path, probe); err != nil {
		t.Skipf("file symlink unavailable (%v); recorded not_run", err)
	}
	d := defaultDeps()
	d.beforeOpen = func(p string) {
		if p == path {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(root, "real", "b.md"), p); err != nil {
				t.Fatal(err)
			}
		}
	}
	got, _ := projectWith(t, d, root)
	expectProject(t, got, "rejected", []string{"input-unreadable a.md", "valid aip.yaml", "valid real/b.md"}, nil)
}

// TestProjectBoundOrder: when two bounds are crossed, the one reached first in walk order is
// reported. The root listing is counted before aip.yaml is read, and aip.yaml before any
// subdirectory is listed.
func TestProjectBoundOrder(t *testing.T) {
	cfg := fixture(t, "valid-project-config.yaml")
	root := build(t, tree{"aip.yaml": cfg, "z/1.txt": "", "z/2.txt": "", "z/3.txt": ""})
	for _, c := range []struct {
		code string
		l    walkLimits
	}{
		// Root lists .git, aip.yaml, z (3); z lists 3 more.
		{"PROJECT-LIMIT-BYTES", walkLimits{depth: 32, entries: 4, candidates: 10, bytes: 1, diagnostics: 10}},
		{"PROJECT-LIMIT-ENTRIES", walkLimits{depth: 32, entries: 2, candidates: 10, bytes: 1, diagnostics: 10}},
	} {
		d, _ := projectWith(t, withLimits(c.l), root)
		expectProject(t, d, "project-limit-exceeded", nil, []string{"error " + c.code + " "})
	}
}

// TestProjectBoundaryCounted: a VCS boundary is listed to be recognised, so its entries count
// toward the entries bound and its depth toward the depth bound.
func TestProjectBoundaryCounted(t *testing.T) {
	cfg := fixture(t, "valid-project-config.yaml")
	root := build(t, tree{"aip.yaml": cfg, "v/.git/": "", "v/1.md": "", "v/2.md": "", "a/b/.git/": ""})
	// Listed: root (.git, a, aip.yaml, v), a (b), b (.git), v (.git, 1.md, 2.md).
	ok := walkLimits{depth: 2, entries: 9, candidates: 10, bytes: 1 << 20, diagnostics: 10}
	d, _ := projectWith(t, withLimits(ok), root)
	expectProject(t, d, "valid", []string{"valid aip.yaml"}, []string{"notice PROJECT-VCS-BOUNDARY a/b", "notice PROJECT-VCS-BOUNDARY v"})
	for _, c := range []struct {
		code string
		set  func(*walkLimits)
	}{
		{"PROJECT-LIMIT-ENTRIES", func(l *walkLimits) { l.entries-- }},
		{"PROJECT-LIMIT-DEPTH", func(l *walkLimits) { l.depth-- }},
	} {
		l := ok
		c.set(&l)
		d, _ := projectWith(t, withLimits(l), root)
		expectProject(t, d, "project-limit-exceeded", nil, []string{"error " + c.code + " "})
	}
}

// TestProjectLargeDirectory: a directory larger than one listing chunk is counted exactly, and
// the entries bound stops it (review 2026-12-08 M3).
func TestProjectLargeDirectory(t *testing.T) {
	cfg := fixture(t, "valid-project-config.yaml")
	tr := tree{"aip.yaml": cfg}
	n := 2*listChunk + 5
	for i := 0; i < n; i++ {
		tr[fmt.Sprintf("big/f%05d.txt", i)] = ""
	}
	root := build(t, tr)
	exact := walkLimits{depth: 32, entries: 3 + n, candidates: 10, bytes: 1 << 20, diagnostics: 10}
	d, _ := projectWith(t, withLimits(exact), root)
	expectProject(t, d, "valid", []string{"valid aip.yaml"}, nil)
	exact.entries--
	d, _ = projectWith(t, withLimits(exact), root)
	expectProject(t, d, "project-limit-exceeded", nil, []string{"error PROJECT-LIMIT-ENTRIES "})
}

// TestProjectBounds: each §6 bound passes at exactly its measured value and fails one below it,
// which is the same tree at value + 1.
func TestProjectBounds(t *testing.T) {
	cfg := fixture(t, "valid-project-config.yaml")
	story := fixture(t, "valid-story.md")
	tr := tree{"aip.yaml": cfg, "a/b/S-001.md": story, "a/S-002.md": strings.Replace(story, "status: new\n", "", 1), "x y/": ""}
	root := build(t, tr)
	var size int64
	for p, c := range tr {
		if candidateSuffix(p) {
			size += int64(len(c))
		}
	}
	// Listed: the root (.git, a, aip.yaml, "x y"), a (S-002.md, b) and b (S-001.md).
	measured := walkLimits{depth: 2, entries: 7, candidates: 3, bytes: size, diagnostics: 2}
	d, _ := projectWith(t, withLimits(measured), root)
	expectProject(t, d, "rejected", []string{"schema-invalid a/S-002.md", "valid a/b/S-001.md", "valid aip.yaml"}, []string{"notice PROJECT-DIR-NONPORTABLE ."})
	for _, c := range []struct {
		code string
		set  func(*walkLimits)
	}{
		{"PROJECT-LIMIT-DEPTH", func(l *walkLimits) { l.depth-- }},
		{"PROJECT-LIMIT-ENTRIES", func(l *walkLimits) { l.entries-- }},
		{"PROJECT-LIMIT-CANDIDATES", func(l *walkLimits) { l.candidates-- }},
		{"PROJECT-LIMIT-BYTES", func(l *walkLimits) { l.bytes-- }},
		{"PROJECT-LIMIT-DIAGNOSTICS", func(l *walkLimits) { l.diagnostics-- }},
	} {
		l := measured
		c.set(&l)
		d, code := projectWith(t, withLimits(l), root)
		expectProject(t, d, "project-limit-exceeded", nil, []string{"error " + c.code + " "})
		if code != 4 || d.Root == nil {
			t.Fatalf("%s: exit %d", c.code, code)
		}
	}
}

// TestProjectLimitValues pins the H8 values recorded in the revision-3 decision record.
func TestProjectLimitValues(t *testing.T) {
	if want := (walkLimits{depth: 32, entries: 100000, candidates: 1000, bytes: 67108864, diagnostics: 10000}); projectLimits != want {
		t.Fatalf("projectLimits %+v, want %+v", projectLimits, want)
	}
}

// TestProjectNoWrites: the walk changes no byte, mode or modification time, and help and version
// never look at the working directory (G1.8).
func TestProjectNoWrites(t *testing.T) {
	root := g2Root(t)
	snapshot := func() string {
		var log strings.Builder
		filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Lstat(p) // the entry's own metadata; Windows directory listings lag
			if err != nil {
				t.Fatal(err)
			}
			sum := ""
			if info.Mode().IsRegular() {
				b, _ := os.ReadFile(p)
				sum = fmt.Sprintf("%x", sha256.Sum256(b))
			}
			fmt.Fprintf(&log, "%s|%s|%s|%s\n", p, info.ModTime().UTC().Format(time.RFC3339Nano), info.Mode(), sum)
			return nil
		})
		return log.String()
	}
	before := snapshot()
	project(t, root)
	runIn(t, root, "validate", "--project")
	if after := snapshot(); after != before {
		t.Fatalf("project validate changed the tree:\n%s\n%s", before, after)
	}
	d := defaultDeps()
	d.wd = func() (string, error) { t.Fatal("working directory read"); return "", nil }
	for _, args := range [][]string{{"help"}, {"version"}, {"help", "validate"}, {"validate", "--help"}} {
		var out, errOut bytes.Buffer
		if d.run(args, &out, &errOut) != 0 {
			t.Fatalf("%q", args)
		}
	}
}

func TestProjectGrammarAndFailures(t *testing.T) {
	invalid := gEnv("null", "null", gInvalidErr)
	for _, a := range [][]string{
		{"validate", "--project", "x"}, {"validate", "--project", "--project"}, {"validate", "--project", "--help"},
		{"validate", "--", "--project"}, {"validate", "--config", "aip.yaml"}, {"validate", "--project", "--config", "aip.yaml"},
		{"--project"}, {"help", "--project"}, {"validate", "--Project"}, {"validate", "--project", "x.md"},
	} {
		runGolden(t, a, 2, gInvalidText)
		if !containsString(a, "--") {
			runGolden(t, append([]string{"--json"}, a...), 2, invalid)
		}
	}
	injected := defaultDeps()
	injected.project = func(*deps) (projectData, error) { return projectData{}, errors.New("injected") }
	runGoldenWith(t, injected, []string{"validate", "--project"}, 1, gInternalText)
	runGoldenWith(t, injected, []string{"--json", "validate", "--project"}, 1, gEnv("null", "null", gInternalErr))
	// Results that break the result invariants are internal failures, never success.
	injected.project = func(*deps) (projectData, error) { return projectData{Result: "valid"}, nil }
	runGoldenWith(t, injected, []string{"validate", "--project"}, 1, gInternalText)
	injected.project = func(*deps) (projectData, error) {
		return projectData{Coverage: "structural-only", Scope: "project", Result: "valid", ShadowedRoots: []string{}, Files: []projectFile{}, Project: []projectNote{}}, nil
	}
	runGoldenWith(t, injected, []string{"validate", "--project"}, 1, gInternalText) // valid without a root

	root := build(t, g1Tree(t))
	d := withWD(defaultDeps(), root)
	for _, args := range [][]string{{"validate", "--project"}, {"--json", "validate", "--project"}} {
		out := &failingWriter{}
		var errOut bytes.Buffer
		want := gOutputText
		if args[0] == "--json" {
			want = gEnv("null", "null", gOutputErr)
		}
		if code := d.run(args, out, &errOut); code != 1 || out.calls != 1 || errOut.String() != want {
			t.Fatalf("%q: exit %d stderr %q", args, code, errOut.String())
		}
	}
	// A catalog failure is exit 1 internal_error.
	d.loadCatalog = func() (*structural.Catalog, error) { return nil, errors.New("injected") }
	runGoldenWith(t, d, []string{"validate", "--project"}, 1, gInternalText)
}

// projectEntry places data at rel in a fresh project and returns its file entry, or nil, plus the
// project notes.
func projectEntry(t *testing.T, d *deps, cfg, rel string, data []byte) (*projectFile, []string) {
	t.Helper()
	root := build(t, tree{"aip.yaml": cfg})
	fill(t, root, tree{rel: string(data)})
	p, err := withWD(d, root).validateProject()
	if err != nil {
		t.Fatal(err)
	}
	for i := range p.Files {
		if p.Files[i].Path == rel {
			return &p.Files[i], notes(p)
		}
	}
	return nil, notes(p)
}

func aipVersion(data []byte) bool {
	instance, _, err := structural.LoadArtifact(data, structural.FormYAML)
	v, _ := instance["schemaVersion"].(string)
	return err == nil && strings.HasPrefix(v, "aip-")
}

// differential checks one input against single-file validate of the same bytes.
func differential(t *testing.T, d *deps, cfg, id, form string, data []byte, counts map[string]int) {
	t.Helper()
	rel := "c/input.yaml"
	if form == "markdown" {
		rel = "c/input.md"
	}
	single, err := d.validateFile(writeInput(t, t.TempDir(), filepath.Base(rel), data))
	if err != nil {
		t.Fatal(err)
	}
	entry, ns := projectEntry(t, d, cfg, rel, data)
	var want *projectFile
	var wantNotes []string
	switch {
	case form == "markdown" && !hasFence(data):
		counts["md-not-fenced"]++
	case form != "markdown" && single.Result == "structural-reject":
		wantNotes = []string{"notice PROJECT-YAML-UNCLASSIFIED " + rel}
		counts["yaml-unclassified"]++
	case form != "markdown" && !aipVersion(data):
		counts["yaml-ignored"]++
	case form != "markdown" && family(single) == "project-config":
		f := rejected("form-mismatch", finding{"FORM-FAMILY-MISMATCH", "/schemaVersion"})
		want = &projectFile{rel, nil, f.Result, f.Diagnostics}
		counts["project-config-elsewhere"]++
	default:
		want = &projectFile{rel, single.Family, single.Result, single.Diagnostics}
		counts[single.Result]++
	}
	if !reflect.DeepEqual(entry, want) || !reflect.DeepEqual(ns, wantNotes) {
		t.Fatalf("%s: entry %+v notes %q, want %+v notes %q (single %+v)", id, entry, ns, want, wantNotes, single)
	}
}

// cachedCatalog returns the default dependencies with the catalog loaded once, on t.
func cachedCatalog(t *testing.T) *deps {
	t.Helper()
	c, err := structural.LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	d := defaultDeps()
	d.loadCatalog = func() (*structural.Catalog, error) { return c, nil }
	return d
}

// TestProjectReplayS7 replays every S7 raw-byte load case through project mode.
func TestProjectReplayS7(t *testing.T) {
	d := cachedCatalog(t)
	cfg := fixture(t, "valid-project-config.yaml")
	raw, err := os.ReadFile(filepath.Join(repoRoot, "protocol", "contracts", "b01-slice-07", "fixtures", "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct{ ID, Form, Input string }
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, c := range f.Cases {
		data, err := base64.StdEncoding.DecodeString(c.Input)
		if err != nil {
			t.Fatal(err)
		}
		differential(t, d, cfg, c.ID, c.Form, data, counts)
	}
	t.Logf("S7 cases=%d %v", len(f.Cases), counts)
	for _, r := range []string{"valid", "structural-reject", "schema-invalid", "unsupported-version", "yaml-unclassified"} {
		if counts[r] == 0 {
			t.Fatalf("no S7 case reached %s", r)
		}
	}
}

// TestProjectReplayS6 replays every S6 structural instance, written as in TestValidateS6.
func TestProjectReplayS6(t *testing.T) {
	d := cachedCatalog(t)
	cfg := fixture(t, "valid-project-config.yaml")
	raw, err := os.ReadFile(filepath.Join(repoRoot, "protocol", "contracts", "b01-slice-06", "fixtures", "structural.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			ID, Family string
			Input      json.RawMessage
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, c := range f.Cases {
		var b bytes.Buffer
		if err := json.Compact(&b, c.Input); err != nil {
			t.Fatal(err)
		}
		b.WriteByte('\n')
		form, data := "yaml", b.Bytes()
		if c.Family == "story" {
			form, data = "markdown", append(append([]byte("---\n"), data...), "---\n"...)
		}
		differential(t, d, cfg, c.ID, form, data, counts)
	}
	t.Logf("S6 cases=%d %v", len(f.Cases), counts)
	for _, r := range []string{"valid", "schema-invalid", "project-config-elsewhere"} {
		if counts[r] == 0 {
			t.Fatalf("no S6 case reached %s", r)
		}
	}
}

// TestProjectPortableNameMatchesSchema compares portableName with the S6 common local-path
// pattern on single segments.
func TestProjectPortableNameMatchesSchema(t *testing.T) {
	cat, _ := cachedCatalog(t).loadCatalog()
	names := []string{
		"a", "A", ".ai", "a.", "..", ".", "-x", "_", "x.md", "x y", "con", "CON.md", "Con.tar.gz", "COM1", "com9.x",
		"COM0", "LPT0", "COM10", "lpt1", "CONSOLE", "NUL", "nul.", ".git", ".GIT", ".hg", ".svn", ".gitignore", "git",
		string(rune(0xe7)), "a:b", `a\b`, "a%20b", strings.Repeat("a", 64), strings.Repeat("a", 65), "", "a..b", "...a",
	}
	for _, n := range names {
		instance := map[string]any{"schemaVersion": "aip-specification-reference-1", "binding": map[string]any{"kind": "local", "path": n}}
		out, err := cat.Validate(instance, "specification-reference")
		if err != nil {
			t.Fatal(err)
		}
		if schema := out.Result == "ok"; schema != portableName(n) {
			t.Fatalf("%q: schema %v, portableName %v (%v)", n, schema, portableName(n), out.Keywords)
		}
	}
}

// FuzzProjectTree materializes small trees from the input and checks the output invariants:
// determinism, exit and result agreement, sorted and portable paths, and consistent summaries.
func FuzzProjectTree(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5})
	f.Add([]byte{6, 7, 8, 9, 10, 11, 12, 13})
	f.Add([]byte("project tree seed with more bytes"))
	names := []string{"a", "B", "b", "x y", ".git", "aip.yaml", "AIP.yaml", "s.md", "S.md", "c.yaml", "d.yml", "CON0.md", "n.txt", ".ai"}
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) > 64 {
			in = in[:64]
		}
		contents := []string{
			fixture(t, "valid-story.md"), fixture(t, "valid-required-check.yaml"), fixture(t, "schema-invalid.yaml"),
			fixture(t, "structural-reject.yaml"), fixture(t, "unsupported-version.yaml"), "---\nx: 1\n---\n", "plain\n", "",
		}
		root := build(t, tree{"aip.yaml": fixture(t, "valid-project-config.yaml")})
		for i := 0; i+2 < len(in); i += 3 {
			parts := []string{}
			for k := 0; k <= int(in[i])%3; k++ {
				parts = append(parts, names[(int(in[i+1])+k*5)%len(names)])
			}
			abs := filepath.Join(root, filepath.FromSlash(strings.Join(parts, "/")))
			if in[i+2]%5 == 0 {
				os.MkdirAll(abs, 0o700)
				continue
			}
			if os.MkdirAll(filepath.Dir(abs), 0o700) == nil {
				os.WriteFile(abs, []byte(contents[int(in[i+2])%len(contents)]), 0o600)
			}
		}
		first, code := runIn(t, root, "--json", "validate", "--project")
		second, _ := runIn(t, root, "--json", "validate", "--project")
		if first != second {
			t.Fatal("not deterministic")
		}
		var o projectOutput
		if err := json.Unmarshal([]byte(first), &o); err != nil || o.Data == nil {
			t.Fatalf("output %q", first)
		}
		d := *o.Data
		if (code == 0) != (d.Result == "valid") || !sort.SliceIsSorted(d.Files, func(i, j int) bool { return d.Files[i].Path < d.Files[j].Path }) {
			t.Fatalf("result or order %q", first)
		}
		re := finish(projectData{Files: d.Files, Project: append([]projectNote{}, d.Project...), Result: d.Result})
		if re.Summary != d.Summary || !reflect.DeepEqual(re.Project, d.Project) {
			t.Fatalf("summary or note order %q", first)
		}
		paths := []string{}
		for _, f := range d.Files {
			paths = append(paths, f.Path)
		}
		for _, n := range d.Project {
			if n.Path != "" && n.Path != "." {
				paths = append(paths, n.Path)
			}
		}
		for _, p := range paths {
			for _, seg := range strings.Split(p, "/") {
				if !portableName(seg) {
					t.Fatalf("non-portable path %q in %q", p, first)
				}
			}
		}
	})
}
