package cli

// Project-level validate (IC-02 revision 3, ic02-cli-4): G1 root discovery from the current
// directory, a bounded link-refusing walk of the project root, per-file results identical to
// single-file validate, and one aggregated project result. Nothing is ever written or executed.

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/barisakdas/aip/internal/structural"
)

// walkLimits are the revision-3 §6 bounds. The values were set on 2026-12-08 under the owner's
// delegation recorded in the revision-3 decision record (H8).
type walkLimits struct {
	depth, entries, candidates int
	bytes                      int64
	diagnostics                int
}

// projectLimits are the H8 values, the default limits of defaultDeps. Nothing assigns it.
var projectLimits = walkLimits{depth: 32, entries: 100000, candidates: 1000, bytes: 64 << 20, diagnostics: 10000}

const (
	configName = "aip.yaml"
	maxRelPath = 240
)

type projectFile struct {
	Path        string    `json:"path"`
	Family      *string   `json:"family"`
	Result      string    `json:"result"`
	Diagnostics []finding `json:"diagnostics"`
}

type projectNote struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Path     string `json:"path"`
}

type projectSummary struct {
	Valid    int `json:"valid"`
	Rejected int `json:"rejected"`
	Errors   int `json:"errors"`
	Notices  int `json:"notices"`
}

type projectData struct {
	Coverage      string         `json:"coverage"`
	Scope         string         `json:"scope"`
	Root          *string        `json:"root"`
	ShadowedRoots []string       `json:"shadowedRoots"`
	Result        string         `json:"result"`
	Summary       projectSummary `json:"summary"`
	Files         []projectFile  `json:"files"`
	Project       []projectNote  `json:"project"`
}

func isVCS(name string) bool {
	return strings.EqualFold(name, ".git") || strings.EqualFold(name, ".hg") || strings.EqualFold(name, ".svn")
}

// isLink is the plainDir rule of the vendor link checks: a symlink, or a Windows junction or
// other reparse point (reported as irregular).
func isLink(m fs.FileMode) bool { return m&(fs.ModeSymlink|fs.ModeIrregular) != 0 }

func candidateSuffix(name string) bool {
	return strings.HasSuffix(name, ".md") || strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")
}

// portableName is one D4.2 path segment: [A-Za-z0-9._-]{1,64}, no trailing dot (so no "." or
// ".."), no VCS metadata name, and no D4a Windows device basename before the first ".".
func portableName(s string) bool {
	if s == "" || len(s) > 64 || s[len(s)-1] == '.' || isVCS(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	base := strings.ToUpper(s)
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	switch base {
	case "CON", "PRN", "AUX", "NUL":
		return false
	}
	return !(len(base) == 4 && (base[:3] == "COM" || base[:3] == "LPT") && '1' <= base[3] && base[3] <= '9')
}

// reportable reports whether an absolute root may be printed (G1.2, revision 3 §3.2 step 5).
func reportable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 {
			return false
		}
	}
	return true
}

func hasFence(data []byte) bool {
	s := string(data[:min(len(data), 5)])
	return strings.HasPrefix(s, "---\n") || s == "---\r\n"
}

// dirScan summarizes one directory listing for discovery and boundary checks.
type dirScan struct {
	exact    bool
	variants int // entries equal to aip.yaml under case folding, the exact one included
	vcs      bool
}

func scanDir(entries []fs.DirEntry) dirScan {
	var s dirScan
	for _, e := range entries {
		n := e.Name()
		if n == configName {
			s.exact = true
		}
		if strings.EqualFold(n, configName) {
			s.variants++
		}
		if isVCS(n) {
			s.vcs = true
		}
	}
	return s
}

// discovery is the §3.2 outcome. result is empty when a usable aip.yaml was found.
type discovery struct {
	root     string
	rootSet  bool
	shadowed []string
	result   string
	code     string
}

func (d *deps) discover() discovery {
	unreadable := discovery{result: "project-root-unusable", code: "PROJECT-ROOT-UNREADABLE"}
	wd, err := d.wd()
	if err == nil {
		wd, err = filepath.Abs(wd)
	}
	if err == nil {
		wd, err = filepath.EvalSymlinks(wd)
	}
	if err != nil {
		return unreadable
	}
	missing := discovery{result: "project-config-missing", code: "PROJECT-CONFIG-MISSING"}
	for d := wd; ; {
		entries, err := os.ReadDir(d)
		if err != nil {
			return unreadable
		}
		s := scanDir(entries)
		if s.exact {
			out := discovery{root: d, rootSet: true}
			info, err := os.Lstat(filepath.Join(d, configName))
			switch {
			case err != nil:
				out.result, out.code = "project-config-unusable", "PROJECT-CONFIG-NOT-REGULAR"
			case isLink(info.Mode()):
				out.result, out.code = "project-config-unusable", "PROJECT-CONFIG-LINK"
			case !info.Mode().IsRegular():
				out.result, out.code = "project-config-unusable", "PROJECT-CONFIG-NOT-REGULAR"
			case s.variants > 1:
				out.result, out.code = "project-config-unusable", "PROJECT-CONFIG-CASE"
			}
			if !s.vcs {
				out.shadowed = shadows(d)
			}
			return out
		}
		if s.variants > 0 {
			return discovery{root: d, rootSet: true, result: "project-config-unusable", code: "PROJECT-CONFIG-CASE"}
		}
		parent := filepath.Dir(d)
		if s.vcs || parent == d {
			return missing
		}
		d = parent
	}
}

// shadows lists the outer directories holding an exact aip.yaml up to the next VCS boundary or the
// filesystem root (G1.4). Outer files are never opened; an unlistable directory ends the search.
func shadows(root string) []string {
	var out []string
	for d := filepath.Dir(root); d != root; root, d = d, filepath.Dir(d) {
		entries, err := os.ReadDir(d)
		if err != nil {
			break
		}
		s := scanDir(entries)
		if s.exact {
			out = append(out, d)
		}
		if s.vcs {
			break
		}
	}
	return out
}

// walker carries the §3.3 walk state and the §6 counters.
type walker struct {
	d          *deps
	catalog    func() (*structural.Catalog, error)
	fsroot     *os.Root // every open resolves beneath the root, so a swapped parent cannot escape
	entries    int
	candidates int
	bytes      int64
	files      []projectFile
	notes      []projectNote
	limit      string // the first PROJECT-LIMIT-* code reached
	// keep, when set (validate --project --references, revision 5 candidate), receives every file
	// result that was added together with its loaded instance. It never changes the walk or its output.
	keep func(path string, d validateData, instance map[string]any)
}

func (w *walker) exceed(code string) {
	if w.limit == "" {
		w.limit = code
	}
}

func (w *walker) note(code, severity, path string) {
	w.notes = append(w.notes, projectNote{code, severity, path})
}

func location(rel string) string {
	if rel == "" {
		return "."
	}
	return rel
}

// rootName is the os.Root name of a slash path relative to the root ("" is the root itself).
func rootName(rel string) string {
	if rel == "" {
		return "."
	}
	return filepath.FromSlash(rel)
}

// listChunk is how many entries list reads at a time, so the entries bound stops a huge
// directory before it is read whole.
const listChunk = 1024

// list opens a directory only if it is a plain directory (no link or junction), checked before
// the open and again on the handle, and returns its entries in byte order of their names. Opens go
// through the os.Root, so a parent swapped for a link after its own listing cannot lead outside the
// root. abs is used only for the beforeOpen hook.
func (w *walker) list(rel, abs string, depth int) ([]fs.DirEntry, bool) {
	if depth > w.d.limits.depth {
		w.exceed("PROJECT-LIMIT-DEPTH")
		return nil, false
	}
	name := rootName(rel)
	before, err := w.fsroot.Lstat(name)
	if err != nil || !before.IsDir() || isLink(before.Mode()) {
		return nil, false
	}
	pinIdentity(before)
	w.d.beforeOpen(abs)
	f, err := w.fsroot.OpenFile(name, os.O_RDONLY|openNonblock, 0)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !after.IsDir() || !os.SameFile(before, after) {
		return nil, false
	}
	var entries []fs.DirEntry
	for {
		chunk, err := f.ReadDir(listChunk)
		w.entries += len(chunk)
		if w.entries > w.d.limits.entries {
			w.exceed("PROJECT-LIMIT-ENTRIES")
			return nil, false
		}
		entries = append(entries, chunk...)
		if errors.Is(err, io.EOF) || err == nil && len(chunk) == 0 {
			break
		}
		if err != nil {
			return nil, false
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, true
}

// read is openEntry: Lstat must show a regular file that is not a link, and the open handle must
// be the same regular file. It returns at most MaxFile+1 bytes and the hard-link count.
func (w *walker) read(rel, abs string) ([]byte, uint64, bool) {
	name := rootName(rel)
	before, err := w.fsroot.Lstat(name)
	if err != nil || !before.Mode().IsRegular() {
		return nil, 0, false
	}
	pinIdentity(before)
	w.d.beforeOpen(abs)
	f, err := w.fsroot.OpenFile(name, os.O_RDONLY|openNonblock, 0)
	if err != nil {
		return nil, 0, false
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, 0, false
	}
	links, ok := w.d.fileLinks(f, after)
	if !ok {
		return nil, 0, false
	}
	data, err := io.ReadAll(io.LimitReader(f, structural.MaxFile+1))
	if err != nil {
		return nil, 0, false
	}
	w.bytes += int64(len(data))
	if w.bytes > w.d.limits.bytes {
		w.exceed("PROJECT-LIMIT-BYTES")
	}
	return data, links, true
}

func (w *walker) add(path string, d validateData) {
	w.candidates++
	if w.candidates > w.d.limits.candidates {
		w.exceed("PROJECT-LIMIT-CANDIDATES")
		return
	}
	w.files = append(w.files, projectFile{path, d.Family, d.Result, d.Diagnostics})
}

// addKept is add plus the keep hook for a file whose instance was loaded.
func (w *walker) addKept(path string, d validateData, instance map[string]any) {
	w.add(path, d)
	if w.keep != nil && w.limit == "" {
		w.keep(path, d, instance)
	}
}

// config validates the root aip.yaml as project-config only.
func (w *walker) config(abs string) error {
	data, links, ok := w.read(configName, abs)
	switch {
	case w.limit != "":
		return nil
	case !ok:
		w.add(configName, rejected("input-unreadable"))
		return nil
	case links > 1:
		w.note("PROJECT-HARDLINK-REJECTED", "error", configName)
		return nil
	}
	d, instance, err := loadValidate(data, structural.FormYAML, []string{"project-config"}, w.catalog)
	if err != nil {
		return err
	}
	w.addKept(configName, d, instance)
	return nil
}

// file classifies and validates one portable regular file with a candidate suffix.
func (w *walker) file(rel, abs string) error {
	data, links, ok := w.read(rel, abs)
	if w.limit != "" {
		return nil
	}
	if !ok {
		w.add(rel, rejected("input-unreadable"))
		return nil
	}
	var d validateData
	var instance map[string]any
	var err error
	if strings.HasSuffix(rel, ".md") {
		if !hasFence(data) {
			return nil
		}
		if links > 1 {
			w.note("PROJECT-HARDLINK-REJECTED", "error", rel)
			return nil
		}
		d, instance, err = loadValidate(data, structural.FormMarkdown, []string{"story"}, w.catalog)
	} else {
		var lerr error
		instance, _, lerr = structural.LoadArtifact(data, structural.FormYAML)
		var reject *structural.Reject
		if errors.As(lerr, &reject) {
			w.note("PROJECT-YAML-UNCLASSIFIED", "notice", rel)
			return nil
		}
		if lerr != nil {
			return lerr
		}
		if v, _ := instance["schemaVersion"].(string); !strings.HasPrefix(v, "aip-") {
			return nil
		}
		if links > 1 {
			w.note("PROJECT-HARDLINK-REJECTED", "error", rel)
			return nil
		}
		d, err = validateInstance(instance, []string{"specification-reference", "required-check"}, w.catalog)
	}
	if err != nil {
		return err
	}
	w.addKept(rel, d, instance)
	return nil
}

// collisions returns the names of a listing that collide under case folding with a sibling, when
// at least one member of the group is a directory or has a candidate suffix (D4.5).
func collisions(entries []fs.DirEntry) map[string]bool {
	groups := map[string][]fs.DirEntry{}
	for _, e := range entries {
		if portableName(e.Name()) {
			k := strings.ToLower(e.Name())
			groups[k] = append(groups[k], e)
		}
	}
	out := map[string]bool{}
	for _, g := range groups {
		if len(g) < 2 {
			continue
		}
		relevant := false
		for _, e := range g {
			relevant = relevant || e.IsDir() || candidateSuffix(e.Name())
		}
		for _, e := range g {
			out[e.Name()] = relevant
		}
	}
	return out
}

// walk visits one listed directory (rel is "" for the root) in byte order of entry names.
func (w *walker) walk(rel, abs string, depth int, entries []fs.DirEntry) error {
	collide := collisions(entries)
	for _, e := range entries {
		if w.limit != "" {
			return nil
		}
		name := e.Name()
		child, childAbs := name, filepath.Join(abs, name)
		if rel != "" {
			child = rel + "/" + name
		}
		if rel == "" && (isVCS(name) || name == configName) {
			continue
		}
		if rel == ".ai" && (name == "config.yaml" || name == "project.yaml") {
			w.note("PROJECT-LEGACY-CONFIG-IGNORED", "notice", child)
			continue
		}
		portable := portableName(name) && len(child) <= maxRelPath
		at := child
		if !portable {
			at = location(rel)
		}
		if collide[name] {
			w.note("PROJECT-CASE-COLLISION", "error", at)
			continue
		}
		typ := e.Type()
		if isLink(typ) || !typ.IsDir() && !typ.IsRegular() {
			if candidateSuffix(name) {
				w.note("PROJECT-ENTRY-REJECTED", "error", at)
			} else {
				w.note("PROJECT-ENTRY-SKIPPED", "notice", at)
			}
			continue
		}
		if typ.IsDir() {
			if !portable {
				w.note("PROJECT-DIR-NONPORTABLE", "notice", location(rel))
				continue
			}
			sub, ok := w.list(child, childAbs, depth+1)
			if w.limit != "" {
				return nil
			}
			if !ok {
				w.note("PROJECT-ENTRY-REJECTED", "error", child)
				continue
			}
			s := scanDir(sub)
			switch {
			case s.vcs:
				w.note("PROJECT-VCS-BOUNDARY", "notice", child)
			case s.variants > 0:
				w.note("PROJECT-NESTED-PROJECT", "notice", child)
			default:
				if err := w.walk(child, childAbs, depth+1, sub); err != nil {
					return err
				}
			}
			continue
		}
		if !candidateSuffix(name) {
			continue
		}
		if !portable {
			w.note("PROJECT-PATH-NONPORTABLE", "error", location(rel))
			continue
		}
		if err := w.file(child, childAbs); err != nil {
			return err
		}
	}
	return nil
}

// sortNotes orders errors before notices, each by path bytes and then code, without duplicates.
func sortNotes(notes []projectNote) []projectNote {
	sort.Slice(notes, func(i, j int) bool {
		a, b := notes[i], notes[j]
		if a.Severity != b.Severity {
			return a.Severity == "error"
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Code < b.Code
	})
	out := []projectNote{}
	for i, n := range notes {
		if i == 0 || n != notes[i-1] {
			out = append(out, n)
		}
	}
	return out
}

func finish(p projectData) projectData {
	p.Project = sortNotes(p.Project)
	p.Summary = projectSummary{}
	for _, f := range p.Files {
		if f.Result == "valid" {
			p.Summary.Valid++
		} else {
			p.Summary.Rejected++
		}
	}
	for _, n := range p.Project {
		if n.Severity == "error" {
			p.Summary.Errors++
		} else {
			p.Summary.Notices++
		}
	}
	if p.Result == "" {
		p.Result = "valid"
		if p.Summary.Rejected > 0 || p.Summary.Errors > 0 {
			p.Result = "rejected"
		}
	}
	return p
}

// validateProject runs revision 3 §3–§4. An error return means exit 1 internal_error.
func (d *deps) validateProject() (projectData, error) {
	p, _, err := d.walkProject(nil)
	return p, err
}

// walkProject is validateProject with an optional keep hook (see walker.keep) that also returns how
// many directory entries the walk listed; with keep nil its result is exactly revision 3.
func (d *deps) walkProject(keep func(path string, v validateData, instance map[string]any)) (projectData, int, error) {
	var w *walker
	p, err := d.walkWith(keep, &w)
	if w == nil {
		return p, 0, err
	}
	return p, w.entries, err
}

func (d *deps) walkWith(keep func(path string, v validateData, instance map[string]any), out **walker) (projectData, error) {
	p := projectData{Coverage: "structural-only", Scope: "project", ShadowedRoots: []string{}, Files: []projectFile{}, Project: []projectNote{}}
	found := d.discover()
	if found.rootSet {
		for _, r := range append([]string{found.root}, found.shadowed...) {
			if !reportable(r) {
				p.Result = "project-root-unusable"
				p.Project = append(p.Project, projectNote{"PROJECT-ROOT-UNREPORTABLE", "error", ""})
				return finish(p), nil
			}
		}
		root := found.root
		p.Root = &root
		p.ShadowedRoots = append(p.ShadowedRoots, found.shadowed...)
		if len(found.shadowed) > 0 {
			p.Project = append(p.Project, projectNote{"PROJECT-CONFIG-SHADOWED", "notice", ""})
		}
	}
	if found.result != "" {
		p.Result = found.result
		p.Project = append(p.Project, projectNote{found.code, "error", ""})
		return finish(p), nil
	}

	var cat *structural.Catalog
	w := &walker{d: d, keep: keep, catalog: func() (*structural.Catalog, error) {
		if cat != nil {
			return cat, nil
		}
		c, err := d.loadCatalog()
		cat = c
		return c, err
	}}
	*out = w
	limited := func() projectData {
		p.Result = "project-limit-exceeded"
		p.Files = []projectFile{}
		p.Project = append(p.Project, projectNote{w.limit, "error", ""})
		return finish(p)
	}
	fsroot, err := os.OpenRoot(found.root)
	if err != nil {
		p.Result = "project-root-unusable"
		p.Project = append(p.Project, projectNote{"PROJECT-ROOT-UNREADABLE", "error", ""})
		return finish(p), nil
	}
	defer fsroot.Close()
	w.fsroot = fsroot
	entries, ok := w.list("", found.root, 0)
	if w.limit != "" {
		return limited(), nil
	}
	if !ok {
		p.Result = "project-root-unusable"
		p.Project = append(p.Project, projectNote{"PROJECT-ROOT-UNREADABLE", "error", ""})
		return finish(p), nil
	}
	if err := w.config(filepath.Join(found.root, configName)); err != nil {
		return projectData{}, err
	}
	if err := w.walk("", found.root, 0, entries); err != nil {
		return projectData{}, err
	}
	if w.limit != "" {
		return limited(), nil
	}
	total := len(sortNotes(append(append([]projectNote{}, p.Project...), w.notes...)))
	for _, f := range w.files {
		total += len(f.Diagnostics)
	}
	if total > d.limits.diagnostics {
		w.exceed("PROJECT-LIMIT-DIAGNOSTICS")
		return limited(), nil
	}
	sort.Slice(w.files, func(i, j int) bool { return w.files[i].Path < w.files[j].Path })
	p.Files = append(p.Files, w.files...)
	p.Project = append(p.Project, w.notes...)
	return finish(p), nil
}
