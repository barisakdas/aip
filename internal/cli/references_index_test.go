package cli

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/barisakdas/aip/internal/refgraph"
)

// fakeEntry is a directory entry that exists only in a prepopulated listing.
type fakeEntry struct {
	name string
	dir  bool
}

func (e fakeEntry) Name() string { return e.name }
func (e fakeEntry) IsDir() bool  { return e.dir }
func (e fakeEntry) Type() fs.FileMode {
	if e.dir {
		return fs.ModeDir
	}
	return 0
}
func (e fakeEntry) Info() (fs.FileInfo, error) { return nil, fs.ErrNotExist }

// TestFoldKeyAgreesWithEqualFold checks foldKey against strings.EqualFold, the D4.5 comparison the
// resolver used before the index, on the hard cases (Kelvin sign, long s, sharp s, Greek sigma,
// invalid UTF-8) and on random pairs drawn from a small alphabet so that matches are frequent.
func TestFoldKeyAgreesWithEqualFold(t *testing.T) {
	alphabet := []string{"a", "A", "k", "K", "\u212a", "s", "S", "\u017f", "\u00df", "\u1e9e", "\u03c3", "\u03c2", "\u03a3",
		"\u0130", "i", "I", "\u0131", "\xff", "\ufffd", "1", ".", "-", "_", "\u01c4", "\u01c5", "\u01c6"}
	rng := rand.New(rand.NewSource(5))
	word := func() string {
		var b strings.Builder
		for n := rng.Intn(4) + 1; n > 0; n-- {
			b.WriteString(alphabet[rng.Intn(len(alphabet))])
		}
		return b.String()
	}
	for _, x := range alphabet {
		for _, y := range alphabet {
			if got, want := foldKey(x) == foldKey(y), strings.EqualFold(x, y); got != want {
				t.Errorf("foldKey(%q)==foldKey(%q) is %v, EqualFold %v", x, y, got, want)
			}
		}
	}
	for i := 0; i < 200000; i++ {
		x, y := word(), word()
		if got, want := foldKey(x) == foldKey(y), strings.EqualFold(x, y); got != want {
			t.Fatalf("foldKey(%q)==foldKey(%q) is %v, EqualFold %v", x, y, got, want)
		}
	}
	if !utf8.ValidString(foldKey("a\xffb")) {
		t.Error("foldKey must write invalid bytes as U+FFFD")
	}
}

// TestResolverIndexScales resolves 10,000 distinct references against a 50,000-entry directory. The
// listing is prepopulated, so the test measures the lookup, not the disk: before the index each
// segment compared every entry (5e8 comparisons here). The cases also prove the index keeps the D4.5
// answers: an exact name that exists only in the listing reaches Lstat (and is missing on disk), a
// differently cased name is a case mismatch, and two names in one fold class are a collision.
func TestResolverIndexScales(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	entries := make([]fs.DirEntry, 0, 50002)
	for i := 0; i < 50000; i++ {
		entries = append(entries, fakeEntry{name: fmt.Sprintf("f%05d.md", i)})
	}
	entries = append(entries, fakeEntry{name: "Twin.md"}, fakeEntry{name: "tWIN.md"})
	r := &rootResolver{d: &deps{}, root: root, lists: map[string]*listing{"": {entries: entries, ok: true}}}
	start := time.Now()
	for i := 0; i < 10000; i++ {
		p := fmt.Sprintf("f%05d.md", i*5)
		if got := r.Resolve(p); got != refgraph.TargetMissing {
			t.Fatalf("Resolve(%s) = %v, want missing on disk", p, got)
		}
	}
	elapsed := time.Since(start)
	if elapsed > time.Second {
		t.Fatalf("10,000 references into 50,000 entries took %v, want under 1s (the old linear scan alone took about 1.5s here)", elapsed)
	}
	t.Logf("10,000 references into 50,000 entries: %v", elapsed)
	for p, want := range map[string]refgraph.Target{
		"F00001.md": refgraph.TargetCaseMismatch,
		"twin.md":   refgraph.TargetCaseCollision,
		"Twin.md":   refgraph.TargetCaseCollision,
		"nope.md":   refgraph.TargetMissing,
	} {
		if got := r.Resolve(p); got != want {
			t.Errorf("Resolve(%s) = %v, want %v", p, got, want)
		}
	}
	if l := r.lists[""]; l.byFold == nil || len(r.lists) != 1 {
		t.Errorf("the root listing must be indexed once and nothing else listed: %d listings", len(r.lists))
	}
}

// TestReferencesCycleBound: a ring of MaxCycleIDs+1 stories prints its first MaxCycleIDs IDs, an
// explicit truncation marker and the cycle length, plus a REF-LIMIT-CYCLE notice, in both forms.
func TestReferencesCycleBound(t *testing.T) {
	n := refgraph.MaxCycleIDs + 1
	tr := r2Tree(t)
	delete(tr, "plans/S-001.md")
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("C-%03d", i)
	}
	for i, id := range ids {
		tr["plans/"+id+".md"] = storyText(t, id, []string{ids[(i+1)%n]}, ".ai/standards/checks.md")
	}
	root := build(t, tr)
	out, code := runIn(t, root, "validate", "--project", "--references")
	want := "ref error REF-DEPENDENCY-CYCLE plans/C-000.md /dependencies C-000 cycle=" + strings.Join(ids[:n-1], ">") +
		fmt.Sprintf(">... cycle_length=%d truncated\n", n)
	if code != 4 || !strings.Contains(out, want) || !strings.Contains(out, "ref notice REF-LIMIT-CYCLE plans/C-000.md /dependencies C-000\n") {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	d, code := refsJSON(t, root)
	c := d.References.Findings[0]
	if code != 4 || c.Code != refgraph.CodeDependencyCycle || len(c.Cycle) != n-1 || c.CycleLength != n || !c.CycleTruncated {
		t.Fatalf("exit %d, finding %+v", code, c)
	}
}

// TestReferencesAdapterRemoval is ADR-004 acceptance test 2 at the only depth an Accepted record makes
// mechanical: canonical policy references (riskPolicy, canonicalPolicy) must lie under .ai/standards/
// (FB F05/F09), so they never reach an agent adapter, and deleting the adapters leaves every reference
// resolving and the references block byte-identical. Adapter content, digests and provenance are not
// assessed (ADR-021 details are open; see the IC-09 rule-authority proposal).
func TestReferencesAdapterRemoval(t *testing.T) {
	tr := r2Tree(t)
	tr["aip.yaml"] = strings.Replace(tr["aip.yaml"], "riskPolicy:", "canonicalPolicy:\n  - kind: local\n    path: .ai/standards/checks.md\nriskPolicy:", 1)
	with := tree{"CLAUDE.md": "# Claude adapter\n\nFollow .ai/standards/checks.md.\n", "AGENTS.md": "# Agents\n", ".claude/rules.md": "# Adapter rules\n"}
	for k, v := range with {
		tr[k] = v
	}
	root := build(t, tr)
	before, code := refsJSON(t, root)
	if code != 0 || before.References.Result != refgraph.ResultConsistent {
		t.Fatalf("with adapters: exit %d, findings %v", code, refCodes(before))
	}
	for p := range with {
		if err := os.Remove(filepath.Join(root, filepath.FromSlash(p))); err != nil {
			t.Fatal(err)
		}
	}
	after, code := refsJSON(t, root)
	if code != 0 {
		t.Fatalf("without adapters: exit %d, findings %v", code, refCodes(after))
	}
	b, _ := json.Marshal(before.References)
	a, _ := json.Marshal(after.References)
	if string(a) != string(b) {
		t.Fatalf("references changed when adapters were removed:\n%s\n%s", b, a)
	}
	var canonical int
	for _, e := range after.References.Edges {
		if e.Kind == refgraph.KindCanonicalPolicy && e.Status == refgraph.StatusResolved {
			canonical++
		}
	}
	if canonical != 1 {
		t.Fatalf("%d resolved canonicalPolicy edges, want 1", canonical)
	}
}
