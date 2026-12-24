package refgraph

// Property and fuzz tests: Analyze never panics on any instance shape, and its output does not depend
// on the order of the artifacts, of the rejected paths, or of the resolver's calls. Large-graph test:
// 5,000 stories within a time bound.

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"strings"
	"testing"
	"time"
)

// randomValue builds an arbitrary JSON-model value, biased toward the shapes Analyze reads.
func randomValue(r *rand.Rand, depth int) any {
	if depth > 3 {
		return "A-001"
	}
	switch r.Intn(9) {
	case 0:
		return nil
	case 1:
		return r.Intn(3) == 0
	case 2:
		return float64(r.Intn(5))
	case 3:
		return []string{"A-001", "A-002", "bad", "", "x.md", "docs/a.md", "../x", "https://h/x"}[r.Intn(8)]
	case 4:
		return local([]string{"docs/a.md", "docs/A.md", "x.md", "../x", "CON", "nest/x.md", ".ai/standards/r.md", "checks/c.yaml"}[r.Intn(8)])
	case 5:
		return issue([]string{"https://h/1", "http://h/1", "https://u@h/1", ""}[r.Intn(4)])
	case 6:
		n := r.Intn(4)
		out := make([]any, n)
		for i := range out {
			out[i] = randomValue(r, depth+1)
		}
		return out
	default:
		m := map[string]any{}
		for _, k := range []string{"kind", "path", "url", "id", "trusted"} {
			if r.Intn(2) == 0 {
				m[k] = randomValue(r, depth+1)
			}
		}
		return m
	}
}

var families = []string{FamilyStory, FamilyRequiredCheck, FamilySpecificationReference, FamilyProjectConfig, "unknown"}

// randomProject draws artifacts that are partly well-formed (so the graph has real edges and cycles)
// and partly arbitrary.
func randomProject(r *rand.Rand) (Input, files) {
	ids := []string{"A-001", "A-002", "A-003", "A-004", "B-001"}
	n := 1 + r.Intn(12)
	in := Input{}
	for i := 0; i < n; i++ {
		path := fmt.Sprintf("p/%02d.md", i)
		var inst map[string]any
		switch fam := families[r.Intn(len(families))]; {
		case fam == FamilyStory && r.Intn(3) > 0:
			var deps []string
			for k := r.Intn(4); k > 0; k-- {
				deps = append(deps, ids[r.Intn(len(ids))])
			}
			inst = storyInstance(ids[r.Intn(len(ids))], deps, randomValue(r, 2), local("docs/a.md"))
			in.Artifacts = append(in.Artifacts, Artifact{path, fam, inst})
		default:
			inst = map[string]any{}
			for _, k := range []string{"id", "dependencies", "specifications", "binding", "policyReference", "requiredChecks", "riskPolicy", "canonicalPolicy"} {
				if r.Intn(2) == 0 {
					inst[k] = randomValue(r, 0)
				}
			}
			in.Artifacts = append(in.Artifacts, Artifact{path, fam, inst})
		}
	}
	if r.Intn(3) == 0 {
		in.Rejected = []string{"checks/c.yaml", "x.md"}
	}
	fs := files{"docs/a.md": TargetFile, "docs/A.md": TargetFile, "checks/c.yaml": TargetFile, "nest/x.md": TargetNestedProject, ".ai/standards/r.md": TargetFile}
	return in, fs
}

func shuffled(r *rand.Rand, in Input) Input {
	out := Input{Artifacts: append([]Artifact(nil), in.Artifacts...), Rejected: append([]string(nil), in.Rejected...)}
	r.Shuffle(len(out.Artifacts), func(i, j int) { out.Artifacts[i], out.Artifacts[j] = out.Artifacts[j], out.Artifacts[i] })
	r.Shuffle(len(out.Rejected), func(i, j int) { out.Rejected[i], out.Rejected[j] = out.Rejected[j], out.Rejected[i] })
	return out
}

func mustJSON(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestOrderIndependence: 500 random projects, each analysed in five shuffled orders, give
// byte-identical JSON. Fixed seed, so a failure reproduces.
func TestOrderIndependence(t *testing.T) {
	r := rand.New(rand.NewSource(20261222))
	for i := 0; i < 500; i++ {
		in, fs := randomProject(r)
		want := mustJSON(t, Analyze(in, fs))
		for k := 0; k < 5; k++ {
			if got := mustJSON(t, Analyze(shuffled(r, in), fs)); got != want {
				t.Fatalf("project %d shuffle %d differs\n got %s\nwant %s", i, k, got, want)
			}
		}
	}
}

// TestAnalyzeDoesNotMutateInput: the caller's slices and instances are unchanged.
func TestAnalyzeDoesNotMutateInput(t *testing.T) {
	in, fs := everyFault()
	before := mustJSON(t, in.Artifacts)
	order := make([]string, len(in.Artifacts))
	for i, a := range in.Artifacts {
		order[i] = a.Path
	}
	Analyze(in, fs)
	if mustJSON(t, in.Artifacts) != before {
		t.Fatal("instances mutated")
	}
	for i, a := range in.Artifacts {
		if a.Path != order[i] {
			t.Fatal("artifact order mutated")
		}
	}
}

// FuzzAnalyze derives a project from the fuzz input: Analyze must not panic, must be order
// independent, and must keep its summary consistent with its edges and findings.
func FuzzAnalyze(f *testing.F) {
	for _, s := range []int64{0, 1, 2, 3, 42, 20261222} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, seed int64) {
		r := rand.New(rand.NewSource(seed))
		in, fs := randomProject(r)
		rep := Analyze(in, fs)
		if got := mustJSON(t, Analyze(shuffled(r, in), fs)); got != mustJSON(t, rep) {
			t.Fatal("order dependent")
		}
		s := rep.Summary
		if s.Edges != len(rep.Edges) || s.Resolved+s.NotResolved+s.Rejected != s.Edges || s.Errors+s.Notices != len(rep.Findings) {
			t.Fatalf("summary %+v inconsistent", s)
		}
		if (s.Errors > 0) != (rep.Result == ResultInconsistent) {
			t.Fatal("result does not follow errors")
		}
		for _, e := range rep.Edges {
			if e.Status != StatusResolved && e.Reason == "" {
				t.Fatalf("edge %+v without reason", e)
			}
		}
	})
}

// TestLargeGraph: 5,000 stories in a dependency chain with 200 extra back edges that form 100 cycles,
// plus a 4,999-deep chain that must not exhaust the stack. Generous bound: 10 s (typically well
// under one second).
func TestLargeGraph(t *testing.T) {
	const n = 5000
	id := func(i int) string { return fmt.Sprintf("S-%05d", i) }
	build := func(cycles bool) Input {
		var arts []Artifact
		for i := 0; i < n; i++ {
			var deps []string
			if i > 0 {
				deps = append(deps, id(i-1))
			}
			// Every 50th story closes a cycle of length 2 back to its successor.
			if cycles && i%50 == 0 && i+1 < n {
				deps = append(deps, id(i+1))
			}
			arts = append(arts, st("s/"+id(i)+".md", id(i), deps, local("d.md")))
		}
		return Input{Artifacts: arts}
	}
	fs := files{"d.md": TargetFile}
	for _, cycles := range []bool{false, true} {
		start := time.Now()
		rep := Analyze(build(cycles), fs)
		elapsed := time.Since(start)
		if elapsed > 10*time.Second {
			t.Fatalf("cycles=%v: %v", cycles, elapsed)
		}
		wantCycles := 0
		if cycles {
			wantCycles = 100
		}
		got := 0
		for _, f := range rep.Findings {
			if f.Code == CodeDependencyCycle {
				got++
				if len(f.Cycle) != 3 || f.Cycle[0] != f.Target || f.Cycle[2] != f.Target {
					t.Fatalf("cycle %v", f.Cycle)
				}
			} else {
				t.Fatalf("unexpected %+v", f)
			}
		}
		if got != wantCycles || rep.Summary.Edges != 2*n-1+wantCycles {
			t.Fatalf("cycles=%v: %d cycle findings, %d edges", cycles, got, rep.Summary.Edges)
		}
		t.Logf("cycles=%v: %d stories, %d edges, %v", cycles, n, rep.Summary.Edges, elapsed)
	}
}

// TestOneLargeCycle: all 100,000 stories in one ring is one SCC and one canonical cycle of 100,000 IDs,
// reported by its first MaxCycleIDs IDs, its length, the truncated marker and one REF-LIMIT-CYCLE notice,
// so the report does not grow with the ring.
func TestOneLargeCycle(t *testing.T) {
	const n = 100000
	var arts []Artifact
	for i := 0; i < n; i++ {
		arts = append(arts, st(fmt.Sprintf("s/%06d.md", i), fmt.Sprintf("R-%06d", i), []string{fmt.Sprintf("R-%06d", (i+1)%n)}, local("d.md")))
	}
	start := time.Now()
	rep := Analyze(Input{Artifacts: arts}, files{"d.md": TargetFile})
	if d := time.Since(start); d > 20*time.Second {
		t.Fatal(d)
	}
	if got := codeList(rep); strings.Join(got, ",") != CodeDependencyCycle+","+CodeLimitCycle {
		t.Fatalf("codes %v", got)
	}
	c := rep.Findings[0]
	if len(c.Cycle) != MaxCycleIDs || c.Cycle[0] != "R-000000" || c.Cycle[MaxCycleIDs-1] != fmt.Sprintf("R-%06d", MaxCycleIDs-1) ||
		c.CycleLength != n || !c.CycleTruncated {
		t.Fatalf("cycle finding %d ids, length %d, truncated %v", len(c.Cycle), c.CycleLength, c.CycleTruncated)
	}
	if l := rep.Findings[1]; l.Severity != SeverityNotice || l.Target != "R-000000" || l.Path != c.Path {
		t.Fatalf("limit notice %+v", l)
	}
	if rep.Summary.Errors != 1 || rep.Summary.Notices != 1 || rep.Result != ResultInconsistent {
		t.Fatalf("summary %+v", rep.Summary)
	}
}

// TestCycleAtTheBound: a cycle of exactly MaxCycleIDs IDs is listed whole and closed, one ID more is cut.
func TestCycleAtTheBound(t *testing.T) {
	for _, n := range []int{MaxCycleIDs, MaxCycleIDs + 1} {
		var arts []Artifact
		for i := 0; i < n; i++ {
			arts = append(arts, st(fmt.Sprintf("s/%03d.md", i), fmt.Sprintf("R-%03d", i), []string{fmt.Sprintf("R-%03d", (i+1)%n)}, local("d.md")))
		}
		rep := Analyze(Input{Artifacts: arts}, files{"d.md": TargetFile})
		c := rep.Findings[0]
		whole := n <= MaxCycleIDs
		if whole != (len(c.Cycle) == n+1 && c.Cycle[n] == c.Cycle[0] && c.CycleLength == 0 && !c.CycleTruncated && len(rep.Findings) == 1) {
			t.Errorf("n=%d: %d ids, length %d, truncated %v, %d findings", n, len(c.Cycle), c.CycleLength, c.CycleTruncated, len(rep.Findings))
		}
		if !whole && (len(c.Cycle) != MaxCycleIDs || c.CycleLength != n || len(rep.Findings) != 2) {
			t.Errorf("n=%d: cut cycle %d ids, length %d", n, len(c.Cycle), c.CycleLength)
		}
	}
}

// TestFindingsBound: 3,000 stories with a missing dependency each give 3,000 errors; the report lists
// MaxFindings of them, then one REF-LIMIT-FINDINGS notice, and the Summary still counts all 3,000.
func TestFindingsBound(t *testing.T) {
	const n = 3000
	var arts []Artifact
	for i := 0; i < n; i++ {
		arts = append(arts, st(fmt.Sprintf("s/%04d.md", i), fmt.Sprintf("M-%04d", i), []string{"GONE-001"}, local("d.md")))
	}
	rep := Analyze(Input{Artifacts: arts}, files{"d.md": TargetFile})
	if len(rep.Findings) != MaxFindings+1 {
		t.Fatalf("%d findings listed", len(rep.Findings))
	}
	last := rep.Findings[MaxFindings]
	if last.Code != CodeLimitFindings || last.Severity != SeverityNotice || last.Path != "" {
		t.Fatalf("last finding %+v", last)
	}
	for _, f := range rep.Findings[:MaxFindings] {
		if f.Code != CodeDependencyMissing {
			t.Fatalf("listed %+v", f)
		}
	}
	if rep.Summary.Errors != n || rep.Summary.Notices != 1 || rep.Result != ResultInconsistent {
		t.Fatalf("summary %+v", rep.Summary)
	}
	// Order independence holds across the cut: the listed part is chosen after sorting.
	rev := make([]Artifact, n)
	for i, x := range arts {
		rev[n-1-i] = x
	}
	if a, b := mustJSON(t, rep), mustJSON(t, Analyze(Input{Artifacts: rev}, files{"d.md": TargetFile})); a != b {
		t.Fatal("the cut depends on input order")
	}
}

// TestNonJSONInstance: an instance that json.Marshal refuses has no canonical bytes. It is never read,
// is reported as REF-INPUT-MALFORMED at its path, makes the analysis incomplete, makes a requiredChecks
// entry naming its path REF-TARGET-INVALID, and the output does not depend on its position in the input.
func TestNonJSONInstance(t *testing.T) {
	odd := []Artifact{
		{Path: "x/nan.md", Family: FamilyStory, Instance: map[string]any{"id": "N-001", "v": math.NaN()}},
		{Path: "x/fn.md", Family: FamilyStory, Instance: map[string]any{"id": "N-001", "v": func() {}}},
		{Path: "x/fn.md", Family: FamilyStory, Instance: map[string]any{"id": "N-002", "v": make(chan int)}},
	}
	good := Artifact{"aip.yaml", FamilyProjectConfig, configInstance([]any{local("x/nan.md")}, local(".ai/standards/risk.md"), nil)}
	var outs []string
	for _, perm := range [][]int{{0, 1, 2, 3}, {3, 2, 1, 0}, {1, 3, 0, 2}, {2, 0, 3, 1}} {
		all := append(append([]Artifact(nil), odd...), good)
		in := make([]Artifact, len(all))
		for i, k := range perm {
			in[i] = all[k]
		}
		rep := Analyze(Input{Artifacts: in}, files{"x/nan.md": TargetFile, "x/fn.md": TargetFile, ".ai/standards/risk.md": TargetFile})
		outs = append(outs, mustJSON(t, rep))
		want := []string{CodeTargetInvalid, CodeInputMalformed, CodeInputMalformed, CodeInputIncomplete}
		if got := codeList(rep); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("perm %v: codes %v", perm, got)
		}
	}
	for _, o := range outs[1:] {
		if o != outs[0] {
			t.Fatal("output depends on the position of a non-JSON instance")
		}
	}
}

func codeList(rep Report) []string {
	out := make([]string, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		out = append(out, f.Code)
	}
	return out
}
