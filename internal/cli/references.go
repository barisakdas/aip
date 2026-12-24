package cli

// validate --project --references: IC-02 revision 5, a Proposed candidate (ic02-cli-5); see
// .ai/decisions/IC-02-revision-5-validate-references-proposal.md. It runs the revision-3 project walk
// unchanged, keeps the instances of the structurally valid files, and hands them to the pure
// internal/refgraph analysis with a file-system Resolver confined to the project root. It reads
// directory listings and file metadata only: a reference target is never opened, read, parsed or
// followed (FD owner condition 1), and nothing is written, executed or fetched (ADR-014.6).

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/barisakdas/aip/internal/refgraph"
)

const (
	contractReferences = "ic02-cli-5"
	coverageReferences = "structural-and-references"
)

const referencesHelp = "Usage: aip [--json] validate --project --references\n" +
	"Validate the project found from the current directory as validate --project does, then check its references (IC-02 revision 5, Proposed candidate, cliContract ic02-cli-5): duplicate IDs, story dependencies (missing, self, cycles), local paths under the D4/D4a rules resolved beneath the project root without following links, requiredChecks families, and D6 issue references, which stay not_resolved.\n" +
	"Coverage structural-and-references; reference targets are never opened. Not assessed: lifecycle, dependency satisfaction, authority, closure, policy trust, issue content. A consistent result is never authority.\n"

// notAssessed is printed with every references result (ADR-013.4: a partial validator says what it did
// not establish).
var notAssessed = []string{"lifecycle", "dependency-satisfaction", "authority", "closure", "policy-trust", "issue-content"}

type referencesBlock struct {
	Result      string             `json:"result"` // consistent, inconsistent or not-run
	Summary     refgraph.Summary   `json:"summary"`
	Edges       []refgraph.Edge    `json:"edges"`
	Findings    []refgraph.Finding `json:"findings"`
	NotAssessed []string           `json:"notAssessed"`
}

// referencesData is the revision-3 project data (coverage structural-and-references) plus the
// references block.
type referencesData struct {
	projectData
	References referencesBlock `json:"references"`
}

// validateReferences runs the walk with a keep hook, then the analysis when the walk reached the
// files (result valid or rejected). An error return means exit 1 internal_error.
func (d *deps) validateReferences() (referencesData, error) {
	var arts []refgraph.Artifact
	keep := func(path string, v validateData, instance map[string]any) {
		if v.Result == "valid" && v.Family != nil && instance != nil {
			arts = append(arts, refgraph.Artifact{Path: path, Family: *v.Family, Instance: instance})
		}
	}
	p, listed, err := d.walkProject(keep)
	if err != nil {
		return referencesData{}, err
	}
	out := referencesData{projectData: p, References: referencesBlock{Result: "not-run",
		Edges: []refgraph.Edge{}, Findings: []refgraph.Finding{}, NotAssessed: notAssessed}}
	out.Coverage = coverageReferences
	if p.Root == nil || (p.Result != "valid" && p.Result != "rejected") {
		return out, nil
	}
	var rejectedPaths []string
	for _, f := range p.Files {
		if f.Result != "valid" {
			rejectedPaths = append(rejectedPaths, f.Path)
		}
	}
	for _, n := range p.Project {
		if n.Severity == "error" && n.Path != "" {
			rejectedPaths = append(rejectedPaths, n.Path)
		}
	}
	fsroot, err := os.OpenRoot(*p.Root)
	if err != nil {
		return referencesData{}, err // the walk just listed this root; failing now is an internal failure
	}
	defer fsroot.Close()
	// One H8 entries bound per run: the resolver may list what the walk left of it.
	res := &rootResolver{d: d, abs: *p.Root, root: fsroot, budget: d.limits.entries - listed, lists: map[string]*listing{}}
	rep := refgraph.Analyze(refgraph.Input{Artifacts: arts, Rejected: rejectedPaths}, res)
	out.References = referencesBlock{Result: rep.Result, Summary: rep.Summary, Edges: rep.Edges,
		Findings: rep.Findings, NotAssessed: notAssessed}
	if out.Result == "valid" && rep.Result != refgraph.ResultConsistent {
		out.Result = "rejected"
	}
	return out, nil
}

// listing is one cached directory listing; limit marks the listing budget as spent. byFold indexes
// the entries by their case-fold class (foldKey), so a segment is looked up once per listing instead of
// compared with every entry; scan caches scanDir of the entries. Both are built at most once per listing.
type listing struct {
	entries   []fs.DirEntry
	ok, limit bool
	byFold    map[string][]int
	scan      *dirScan
}

// fold returns the indexes of the entries equal to name under strings.EqualFold.
func (l *listing) fold(name string) []int {
	if l.byFold == nil {
		l.byFold = make(map[string][]int, len(l.entries))
		for i, e := range l.entries {
			k := foldKey(e.Name())
			l.byFold[k] = append(l.byFold[k], i)
		}
	}
	return l.byFold[foldKey(name)]
}

func (l *listing) scanned() dirScan {
	if l.scan == nil {
		s := scanDir(l.entries)
		l.scan = &s
	}
	return *l.scan
}

// foldKey maps every rune to the smallest rune of its unicode.SimpleFold orbit. strings.EqualFold
// compares rune by rune under exactly that orbit equivalence (invalid UTF-8 included, as U+FFFD), so
// two names have the same key exactly when strings.EqualFold reports them equal.
func foldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < m {
				m = f
			}
		}
		b.WriteRune(m)
	}
	return b.String()
}

// rootResolver is the refgraph.Resolver of the CLI. Every access goes through the os.Root of the project
// root. A path is followed segment by segment through directory listings, never by opening the
// path, so on a case-insensitive file system a differently cased name is still seen (D4.5). Its
// listings spend what the walk left of the H8 entries bound, so one run lists at most that many
// entries in all.
type rootResolver struct {
	d      *deps
	abs    string // the project root, only for the beforeOpen hook
	root   *os.Root
	budget int
	lists  map[string]*listing
}

func (r *rootResolver) list(rel string) *listing {
	if l, ok := r.lists[rel]; ok {
		return l
	}
	l := r.read(rel)
	r.lists[rel] = &l
	return &l
}

// read lists a plain directory: Lstat shows a directory that is not a link, and the open handle is
// that same directory (as walker.list).
func (r *rootResolver) read(rel string) listing {
	name := rootName(rel)
	before, err := r.root.Lstat(name)
	if err != nil || !before.IsDir() || isLink(before.Mode()) {
		return listing{}
	}
	pinIdentity(before)
	r.d.beforeOpen(filepath.Join(r.abs, name))
	f, err := r.root.OpenFile(name, os.O_RDONLY|openNonblock, 0)
	if err != nil {
		return listing{}
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !after.IsDir() || !os.SameFile(before, after) {
		return listing{}
	}
	var entries []fs.DirEntry
	for {
		chunk, err := f.ReadDir(listChunk)
		r.budget -= len(chunk)
		if r.budget < 0 {
			return listing{limit: true}
		}
		entries = append(entries, chunk...)
		if errors.Is(err, io.EOF) || err == nil && len(chunk) == 0 {
			break
		}
		if err != nil {
			return listing{}
		}
	}
	return listing{entries: entries, ok: true}
}

// Resolve follows one D4.2 path from the project root.
//   - D4.5: the entry named by each segment must exist with exactly that name, and no other entry of the
//     directory may equal it under case folding (strings.EqualFold, which also folds the non-ASCII
//     letters some file systems fold, so it fails closed).
//   - D4.4: no segment may be a symlink, junction or other reparse point.
//   - D4.6: the last segment must be a regular file; it is checked with Lstat and never opened.
//   - A directory on the path that holds its own aip.yaml or a VCS marker is a boundary the walk does
//     not cross; no Accepted record says whether a reference may, so it is reported as undefined.
func (r *rootResolver) Resolve(p string) refgraph.Target {
	segs := strings.Split(p, "/")
	dir := ""
	for i, seg := range segs {
		l := r.list(dir)
		switch {
		case l.limit:
			return refgraph.TargetLimit
		case !l.ok:
			return refgraph.TargetUnreadable
		}
		var exact fs.DirEntry
		same := l.fold(seg)
		folds := len(same)
		for _, i := range same {
			if e := l.entries[i]; e.Name() == seg {
				exact = e
			}
		}
		switch {
		case folds > 1:
			return refgraph.TargetCaseCollision
		case exact == nil && folds == 1:
			return refgraph.TargetCaseMismatch
		case exact == nil:
			return refgraph.TargetMissing
		case isLink(exact.Type()):
			return refgraph.TargetLink
		}
		child := seg
		if dir != "" {
			child = dir + "/" + seg
		}
		if i < len(segs)-1 {
			if !exact.IsDir() {
				return refgraph.TargetMissing
			}
			sub := r.list(child)
			switch {
			case sub.limit:
				return refgraph.TargetLimit
			case !sub.ok:
				// read refuses a link here too: the entry type and the Lstat must both show a plain directory.
				if info, err := r.root.Lstat(rootName(child)); err == nil && isLink(info.Mode()) {
					return refgraph.TargetLink
				}
				return refgraph.TargetUnreadable
			}
			s := sub.scanned()
			switch {
			case s.vcs:
				return refgraph.TargetVCSBoundary
			case s.variants > 0:
				return refgraph.TargetNestedProject
			}
			dir = child
			continue
		}
		info, err := r.root.Lstat(rootName(child))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return refgraph.TargetMissing
		case err != nil:
			return refgraph.TargetUnreadable
		case isLink(info.Mode()):
			return refgraph.TargetLink
		case !info.Mode().IsRegular():
			return refgraph.TargetNotFile
		}
		return refgraph.TargetFile
	}
	return refgraph.TargetMissing // unreachable: strings.Split returns at least one segment
}

// renderReferences renders the revision-5 result. A result that breaks its own invariants is an
// internal failure, never a success.
func renderReferences(in invocation, data referencesData) ([]byte, int, error) {
	ref := data.References
	if data.Files == nil || data.Project == nil || data.ShadowedRoots == nil || data.Coverage != coverageReferences ||
		data.Scope != "project" || data.Result == "" || ref.Edges == nil || ref.Findings == nil || ref.NotAssessed == nil {
		return nil, 1, errInternal
	}
	switch ref.Result {
	case refgraph.ResultConsistent, refgraph.ResultInconsistent, "not-run":
	default:
		return nil, 1, errInternal
	}
	valid := data.Result == "valid"
	if valid && (data.Root == nil || data.Summary.Rejected != 0 || data.Summary.Errors != 0 ||
		ref.Result != refgraph.ResultConsistent || ref.Summary.Errors != 0) {
		return nil, 1, errInternal
	}
	var text strings.Builder
	writeProject(&text, "aip validate --project --references", data.projectData)
	text.WriteString("references: " + ref.Result + "\n")
	for _, f := range ref.Findings {
		text.WriteString("ref " + f.Severity + " " + f.Code + " " + dash(f.Path) + " " + dash(f.Pointer) + " " + dash(f.Target))
		if f.Reason != "" {
			text.WriteString(" reason=" + f.Reason)
		}
		if len(f.Cycle) > 0 {
			text.WriteString(" cycle=" + strings.Join(f.Cycle, ">"))
		}
		if f.CycleTruncated {
			fmt.Fprintf(&text, ">... cycle_length=%d truncated", f.CycleLength)
		}
		text.WriteString("\n")
	}
	s := ref.Summary
	fmt.Fprintf(&text, "references summary: edges=%d resolved=%d not_resolved=%d rejected=%d errors=%d notices=%d\n",
		s.Edges, s.Resolved, s.NotResolved, s.Rejected, s.Errors, s.Notices)
	text.WriteString("coverage: " + coverageReferences + "\n")
	text.WriteString("not assessed: " + strings.Join(ref.NotAssessed, ", ") + "\n")
	if valid {
		b, err := encode(in, data, nil, text.String())
		return b, 0, err
	}
	d := diagnosticFor("validation_failed")
	b, err := encode(in, data, &d, text.String())
	return b, 4, err
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
