package refgraph

// Table-driven tests: every finding code has at least one case that produces it and the baseline
// proves that the same shape without the fault produces nothing.

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func local(p string) map[string]any { return map[string]any{"kind": "local", "path": p} }
func issue(u string) map[string]any { return map[string]any{"kind": "issue", "url": u} }

func storyInstance(id string, deps []string, specs ...any) map[string]any {
	d := make([]any, len(deps))
	for i, x := range deps {
		d[i] = x
	}
	sec := func(h string) map[string]any { return map[string]any{"kind": "section", "heading": h} }
	return map[string]any{
		"schemaVersion": "aip-story-1", "id": id, "status": "new", "dependencies": d, "specifications": specs,
		"intent": sec("Goal"), "scope": sec("Scope"), "requiredVerification": sec("Verification requirements"),
		"acceptanceCriteria": map[string]any{"kind": "section-list", "heading": "Acceptance criteria"},
	}
}

func checkInstance(id string, policy any) map[string]any {
	return map[string]any{
		"schemaVersion": "aip-required-check-1", "id": id, "policyReference": policy, "policyVersion": "1",
		"applicabilityDeclaration": map[string]any{"outcome": "applicable", "rationale": "r"},
		"requestedSources":         []any{"local"},
	}
}

func configInstance(checks []any, risk any, canonical []any) map[string]any {
	c := map[string]any{"schemaVersion": "aip-project-config-1", "protocolVersion": "aip-core-1", "profile": "lite",
		"scope": "s", "requiredChecks": checks, "riskPolicy": risk}
	if canonical != nil {
		c["canonicalPolicy"] = canonical
	}
	return c
}

func specInstance(binding any) map[string]any {
	return map[string]any{"schemaVersion": "aip-specification-reference-1", "binding": binding}
}

func st(path, id string, deps []string, specs ...any) Artifact {
	return Artifact{path, FamilyStory, storyInstance(id, deps, specs...)}
}

// files is a Resolver over a fixed table: listed paths answer their Target, others TargetMissing.
type files map[string]Target

func (f files) Resolve(p string) Target {
	if t, ok := f[p]; ok {
		return t
	}
	return TargetMissing
}

// baseline is a consistent project: aip.yaml, one required check, two stories and one specification
// reference document. Each case below changes one thing.
func baseline() ([]Artifact, files) {
	return []Artifact{
		{"aip.yaml", FamilyProjectConfig, configInstance([]any{local("checks/a.yaml")}, local(".ai/standards/risk.md"), []any{local(".ai/standards/rules.md")})},
		{"checks/a.yaml", FamilyRequiredCheck, checkInstance("story-acceptance", local(".ai/standards/checks.md"))},
		st("plans/A-001.md", "A-001", nil, local("docs/spec.md")),
		st("plans/A-002.md", "A-002", []string{"A-001"}, local("specs/api.yaml")),
		{"specs/api.yaml", FamilySpecificationReference, specInstance(local("docs/api.md"))},
	}, files{
		"checks/a.yaml": TargetFile, ".ai/standards/risk.md": TargetFile, ".ai/standards/rules.md": TargetFile,
		".ai/standards/checks.md": TargetFile, "docs/spec.md": TargetFile, "specs/api.yaml": TargetFile, "docs/api.md": TargetFile,
	}
}

func codes(rep Report) []string {
	out := make([]string, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		s := f.Severity + " " + f.Code + " " + f.Path + " " + f.Pointer + " " + f.Target
		if f.Reason != "" {
			s += " reason=" + f.Reason
		}
		if len(f.Cycle) > 0 {
			s += " cycle=" + strings.Join(f.Cycle, ">")
		}
		out = append(out, s)
	}
	return out
}

func TestBaselineConsistent(t *testing.T) {
	arts, fs := baseline()
	rep := Analyze(Input{Artifacts: arts}, fs)
	if rep.Result != ResultConsistent || len(rep.Findings) != 0 {
		t.Fatalf("baseline: %v", codes(rep))
	}
	want := Summary{Edges: 8, Resolved: 8}
	if rep.Summary != want {
		t.Fatalf("summary %+v", rep.Summary)
	}
	// Edges are ordered by artifact path, then pointer.
	var got []string
	for _, e := range rep.Edges {
		got = append(got, e.From+e.Pointer+"="+e.Status)
	}
	wantEdges := []string{"aip.yaml/canonicalPolicy/0=resolved", "aip.yaml/requiredChecks/0=resolved", "aip.yaml/riskPolicy=resolved",
		"checks/a.yaml/policyReference=resolved", "plans/A-001.md/specifications/0=resolved", "plans/A-002.md/dependencies/0=resolved",
		"plans/A-002.md/specifications/0=resolved", "specs/api.yaml/binding=resolved"}
	if !reflect.DeepEqual(got, wantEdges) {
		t.Fatalf("edges\n got %q\nwant %q", got, wantEdges)
	}
}

type mutation func(arts []Artifact, fs files) ([]Artifact, files, []string)

func cfg(arts []Artifact) map[string]any { return arts[0].Instance }

func TestFindingCodes(t *testing.T) {
	cases := []struct {
		name string
		mut  mutation
		want []string
	}{
		{"input malformed: dependencies not an array", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[2].Instance["dependencies"] = "A-002"
			return a, f, nil
		}, []string{"error REF-INPUT-MALFORMED plans/A-001.md /dependencies "}},
		{"input malformed: id not a string, specifications missing", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[2].Instance["id"] = 7
			delete(a[2].Instance, "specifications")
			return a, f, nil
		}, []string{"error REF-INPUT-MALFORMED plans/A-001.md /id ", "error REF-INPUT-MALFORMED plans/A-001.md /specifications ",
			"error REF-DEPENDENCY-MISSING plans/A-002.md /dependencies/0 A-001"}},
		{"input malformed: dependency item not a string", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[3].Instance["dependencies"] = []any{3.0}
			return a, f, nil
		}, []string{"error REF-INPUT-MALFORMED plans/A-002.md /dependencies/0 "}},
		{"input malformed: required reference absent", func(a []Artifact, f files) ([]Artifact, files, []string) {
			delete(a[1].Instance, "policyReference")
			delete(cfg(a), "requiredChecks")
			return a, f, nil
		}, []string{"error REF-INPUT-MALFORMED aip.yaml /requiredChecks ", "error REF-INPUT-MALFORMED checks/a.yaml /policyReference "}},
		{"input incomplete", func(a []Artifact, f files) ([]Artifact, files, []string) {
			return a, f, []string{"plans/A-009.md"}
		}, []string{"notice REF-INPUT-INCOMPLETE   "}},
		{"id invalid", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[2].Instance["id"] = "a-001"
			a[1].Instance["id"] = "Bad"
			return a, f, nil
		}, []string{"error REF-ID-INVALID checks/a.yaml /id ", "error REF-ID-INVALID plans/A-001.md /id ",
			"error REF-DEPENDENCY-MISSING plans/A-002.md /dependencies/0 A-001"}},
		{"dependency id invalid", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[3].Instance["dependencies"] = []any{"a-1"}
			return a, f, nil
		}, []string{"error REF-ID-INVALID plans/A-002.md /dependencies/0 "}},
		{"duplicate story and check IDs", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a = append(a, st("other/A-001.md", "A-001", nil, local("docs/spec.md")),
				Artifact{"checks/b.yaml", FamilyRequiredCheck, checkInstance("story-acceptance", local(".ai/standards/checks.md"))})
			return a, f, nil
		}, []string{"error REF-ID-DUPLICATE checks/a.yaml /id story-acceptance", "error REF-ID-DUPLICATE checks/b.yaml /id story-acceptance",
			"error REF-ID-DUPLICATE other/A-001.md /id A-001", "error REF-ID-DUPLICATE plans/A-001.md /id A-001",
			"error REF-UNDEFINED-BY-CONTRACT plans/A-002.md /dependencies/0 A-001 reason=duplicate-target-id"}},
		{"dependency missing", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[3].Instance["dependencies"] = []any{"A-001", "Z-404"}
			return a, f, nil
		}, []string{"error REF-DEPENDENCY-MISSING plans/A-002.md /dependencies/1 Z-404"}},
		{"self dependency", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[2].Instance["dependencies"] = []any{"A-001"}
			return a, f, nil
		}, []string{"error REF-DEPENDENCY-SELF plans/A-001.md /dependencies/0 A-001"}},
		{"two-node cycle", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[2].Instance["dependencies"] = []any{"A-002"}
			return a, f, nil
		}, []string{"error REF-DEPENDENCY-CYCLE plans/A-001.md /dependencies A-001 cycle=A-001>A-002>A-001"}},
		{"three-node cycle written from its smallest ID", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[2].Instance["dependencies"] = []any{"A-003"}
			a = append(a, st("plans/A-003.md", "A-003", []string{"A-002"}, local("docs/spec.md")))
			return a, f, nil
		}, []string{"error REF-DEPENDENCY-CYCLE plans/A-001.md /dependencies A-001 cycle=A-001>A-003>A-002>A-001"}},
		{"kind invalid", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[2].Instance["specifications"] = []any{"docs/spec.md", map[string]any{"kind": "remote", "path": "x"},
				map[string]any{"kind": "local", "path": "docs/spec.md", "trusted": true}, map[string]any{"kind": "local"}}
			return a, f, nil
		}, []string{"error REF-KIND-INVALID plans/A-001.md /specifications/0 ", "error REF-KIND-INVALID plans/A-001.md /specifications/1 ",
			"error REF-KIND-INVALID plans/A-001.md /specifications/2 ", "error REF-KIND-INVALID plans/A-001.md /specifications/3 "}},
		{"kind not allowed: issue where only local is", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[1].Instance["policyReference"] = issue("https://h/p")
			cfg(a)["requiredChecks"] = []any{issue("https://h/c")}
			cfg(a)["riskPolicy"] = issue("https://h/r")
			cfg(a)["canonicalPolicy"] = []any{issue("https://h/s")}
			return a, f, nil
		}, []string{"error REF-KIND-NOT-ALLOWED aip.yaml /canonicalPolicy/0 ", "error REF-KIND-NOT-ALLOWED aip.yaml /requiredChecks/0 ",
			"error REF-KIND-NOT-ALLOWED aip.yaml /riskPolicy ", "error REF-KIND-NOT-ALLOWED checks/a.yaml /policyReference "}},
		{"issue invalid, including D6.4 trust properties", func(a []Artifact, f files) ([]Artifact, files, []string) {
			trusted := issue("https://h/x")
			trusted["trusted"] = true
			snap := issue("https://h/x")
			snap["snapshot"] = "local"
			a[2].Instance["specifications"] = []any{issue("http://h/x"), trusted, snap, map[string]any{"kind": "issue"}, local("docs/spec.md")}
			return a, f, nil
		}, []string{"error REF-ISSUE-INVALID plans/A-001.md /specifications/0 ", "error REF-ISSUE-INVALID plans/A-001.md /specifications/1 ",
			"error REF-ISSUE-INVALID plans/A-001.md /specifications/2 ", "error REF-ISSUE-INVALID plans/A-001.md /specifications/3 "}},
		{"issue not resolved; issue-only story", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[2].Instance["specifications"] = []any{issue("https://github.com/org/repo/issues/12")}
			a[4].Instance["binding"] = issue("https://github.com/org/repo/issues/13")
			a[3].Instance["specifications"] = []any{issue("https://github.com/org/repo/issues/14"), local("docs/spec.md")}
			return a, f, nil
		}, []string{"notice REF-SPECIFICATIONS-ISSUE-ONLY plans/A-001.md /specifications  reason=unresolved-issue",
			"notice REF-ISSUE-NOT-RESOLVED plans/A-001.md /specifications/0  reason=unresolved-issue",
			"notice REF-ISSUE-NOT-RESOLVED plans/A-002.md /specifications/0  reason=unresolved-issue",
			"notice REF-ISSUE-NOT-RESOLVED specs/api.yaml /binding  reason=unresolved-issue"}},
		{"path grammar codes", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[2].Instance["specifications"] = []any{local("../x.md"), local("/etc/x"), local(`a\b.md`), local("NUL.md"), local(".git/x"), local("a b")}
			return a, f, nil
		}, []string{"error REF-PATH-TRAVERSAL plans/A-001.md /specifications/0 ", "error REF-PATH-ABSOLUTE plans/A-001.md /specifications/1 ",
			"error REF-PATH-BACKSLASH plans/A-001.md /specifications/2 ", "error REF-PATH-DEVICE-NAME plans/A-001.md /specifications/3 ",
			"error REF-PATH-VCS plans/A-001.md /specifications/4 ", "error REF-PATH-INVALID plans/A-001.md /specifications/5 "}},
		{"policy outside .ai/standards", func(a []Artifact, f files) ([]Artifact, files, []string) {
			cfg(a)["riskPolicy"] = local("docs/risk.md")
			cfg(a)["canonicalPolicy"] = []any{local(".ai/Standards/rules.md")}
			return a, f, nil
		}, []string{"error REF-PATH-NOT-STANDARDS aip.yaml /canonicalPolicy/0 .ai/Standards/rules.md",
			"error REF-PATH-NOT-STANDARDS aip.yaml /riskPolicy docs/risk.md"}},
		{"resolver outcomes", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[2].Instance["specifications"] = []any{local("m.md"), local("d"), local("l/x.md"), local("Case.md"), local("coll.md"),
				local("esc.md"), local("unr.md"), local("nest/x.md"), local("sub/x.md"), local("big/x.md"), local("odd.md")}
			for p, t := range map[string]Target{"d": TargetNotFile, "l/x.md": TargetLink, "Case.md": TargetCaseMismatch,
				"coll.md": TargetCaseCollision, "esc.md": TargetEscape, "unr.md": TargetUnreadable, "nest/x.md": TargetNestedProject,
				"sub/x.md": TargetVCSBoundary, "big/x.md": TargetLimit, "odd.md": Target(99)} {
				f[p] = t
			}
			return a, f, nil
		}, []string{"error REF-TARGET-MISSING plans/A-001.md /specifications/0 m.md", "error REF-TARGET-NOT-FILE plans/A-001.md /specifications/1 d",
			"error REF-PATH-LINK plans/A-001.md /specifications/2 l/x.md", "error REF-PATH-CASE-MISMATCH plans/A-001.md /specifications/3 Case.md",
			"error REF-PATH-CASE-COLLISION plans/A-001.md /specifications/4 coll.md", "error REF-PATH-ESCAPE plans/A-001.md /specifications/5 esc.md",
			"error REF-TARGET-UNREADABLE plans/A-001.md /specifications/6 unr.md",
			"error REF-UNDEFINED-BY-CONTRACT plans/A-001.md /specifications/7 nest/x.md reason=nested-project-boundary",
			"error REF-UNDEFINED-BY-CONTRACT plans/A-001.md /specifications/8 sub/x.md reason=vcs-boundary",
			"error REF-LIMIT-ENTRIES plans/A-001.md /specifications/9 big/x.md",
			"error REF-TARGET-UNREADABLE plans/A-001.md /specifications/10 odd.md"}},
		{"requiredChecks families (FB F06)", func(a []Artifact, f files) ([]Artifact, files, []string) {
			cfg(a)["requiredChecks"] = []any{local("checks/a.yaml"), local("plans/A-001.md"), local("README.md"), local("checks/bad.yaml"), local("aip.yaml")}
			f["plans/A-001.md"], f["README.md"], f["checks/bad.yaml"], f["aip.yaml"] = TargetFile, TargetFile, TargetFile, TargetFile
			return a, f, []string{"checks/bad.yaml"}
		}, []string{"error REF-TARGET-WRONG-FAMILY aip.yaml /requiredChecks/1 plans/A-001.md", "error REF-TARGET-NOT-ARTIFACT aip.yaml /requiredChecks/2 README.md",
			"error REF-TARGET-INVALID aip.yaml /requiredChecks/3 checks/bad.yaml", "error REF-TARGET-WRONG-FAMILY aip.yaml /requiredChecks/4 aip.yaml",
			"notice REF-INPUT-INCOMPLETE   "}},
		{"specification targets are general documents (FD condition 1): no family rule", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[2].Instance["specifications"] = []any{local("plans/A-002.md"), local("aip.yaml"), local("specs/api.yaml")}
			a[1].Instance["policyReference"] = local("plans/A-001.md")
			f["plans/A-002.md"], f["aip.yaml"], f["plans/A-001.md"] = TargetFile, TargetFile, TargetFile
			return a, f, nil
		}, nil},
		{"reference paths colliding under case folding (D4.5)", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[3].Instance["specifications"] = []any{local("docs/Spec.md")}
			f["docs/Spec.md"] = TargetFile
			return a, f, nil
		}, []string{"error REF-REFERENCE-CASE-COLLISION plans/A-001.md /specifications/0 docs/spec.md",
			"error REF-REFERENCE-CASE-COLLISION plans/A-002.md /specifications/0 docs/Spec.md"}},
		{"story and check IDs equal under case folding", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a[1].Instance["id"] = "a-001"
			return a, f, nil
		}, []string{"error REF-UNDEFINED-BY-CONTRACT checks/a.yaml /id a-001 reason=cross-family-id-case-fold",
			"error REF-UNDEFINED-BY-CONTRACT plans/A-001.md /id A-001 reason=cross-family-id-case-fold"}},
		{"unknown family", func(a []Artifact, f files) ([]Artifact, files, []string) {
			a = append(a, Artifact{"x.yaml", "g1-policy", map[string]any{}})
			return a, f, nil
		}, []string{"error REF-UNDEFINED-BY-CONTRACT x.yaml   reason=unknown-family"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			arts, fs := baseline()
			arts, fs, rejected := c.mut(arts, fs)
			rep := Analyze(Input{Artifacts: arts, Rejected: rejected}, fs)
			got := codes(rep)
			if !reflect.DeepEqual(got, c.want) && !(len(got) == 0 && len(c.want) == 0) {
				t.Fatalf("findings\n got %q\nwant %q", got, c.want)
			}
			errs := false
			for _, w := range c.want {
				errs = errs || strings.HasPrefix(w, "error ")
			}
			if (rep.Result == ResultInconsistent) != errs {
				t.Fatalf("result %s with findings %q", rep.Result, got)
			}
		})
	}
}

// allCodes lists every finding code the package defines.
var allCodes = []string{CodeInputMalformed, CodeInputIncomplete, CodeIDInvalid, CodeIDDuplicate, CodeDependencyMissing, CodeDependencySelf,
	CodeDependencyCycle, CodeKindInvalid, CodeKindNotAllowed, CodeIssueInvalid, CodeIssueNotResolved, CodeSpecificationsIssueOnly,
	CodePathInvalid, CodePathAbsolute, CodePathBackslash, CodePathTraversal, CodePathDeviceName, CodePathVCS, CodePathNotStandards,
	CodePathLink, CodePathCaseMismatch, CodePathCaseCollision, CodePathEscape, CodeReferenceCaseCollision, CodeTargetMissing,
	CodeTargetNotFile, CodeTargetUnreadable, CodeTargetWrongFamily, CodeTargetNotArtifact, CodeTargetInvalid, CodeLimitEntries, CodeUndefined}

// boundCodes are the two output-bound codes. They need a graph larger than the bounds, so
// TestOneLargeCycle and TestFindingsBound reach them instead of everyFault; TestBoundCodesReached keeps
// the two lists together covering every code the package defines.
var boundCodes = []string{CodeLimitFindings, CodeLimitCycle}

func TestBoundCodesReached(t *testing.T) {
	seen := map[string]bool{}
	for _, n := range []int{MaxFindings + 1, MaxCycleIDs + 1} {
		var arts []Artifact
		for i := 0; i < n; i++ {
			dep := fmt.Sprintf("B-%05d", (i+1)%n) // a ring
			if n > MaxFindings {
				dep = "GONE-001" // one missing dependency each
			}
			arts = append(arts, st(fmt.Sprintf("s/%05d.md", i), fmt.Sprintf("B-%05d", i), []string{dep}, local("d.md")))
		}
		for _, f := range Analyze(Input{Artifacts: arts}, files{"d.md": TargetFile}).Findings {
			seen[f.Code] = true
		}
	}
	for _, c := range boundCodes {
		if !seen[c] {
			t.Errorf("code %s not emitted", c)
		}
	}
}

// everyFault is one project holding every fault class at once.
func everyFault() (Input, files) {
	arts, fs := baseline()
	arts[2].Instance["dependencies"] = []any{"A-001", "Z-404", "bad", 1.0}
	arts[3].Instance["dependencies"] = []any{"A-003"}
	arts[1].Instance["id"] = "a-001"
	arts = append(arts, st("plans/A-003.md", "A-003", []string{"A-002"}, issue("https://h/i")),
		st("dup/A-002.md", "A-002", nil, local("docs/spec.md")),
		Artifact{"checks/z.yaml", FamilyRequiredCheck, checkInstance("A", issue("https://h/x"))},
		Artifact{"q.yaml", "other", map[string]any{}},
		Artifact{"m.md", FamilyStory, map[string]any{"id": 1}})
	cfg(arts)["requiredChecks"] = []any{local("plans/A-001.md"), local("README.md"), local("bad.yaml")}
	cfg(arts)["riskPolicy"] = local("docs/r.md")
	cfg(arts)["canonicalPolicy"] = []any{"x", issue("https://h/c")}
	arts[2].Instance["specifications"] = []any{local("../x"), local("/x"), local(`a\b`), local("CON"), local(".git/x"), local("a b"),
		local("docs/SPEC.md"), local("l/x"), local("cm.md"), local("cc.md"), local("esc"), local("unr"), local("nest/x"), local("lim/x"),
		local("dir"), issue("http://x")}
	for p, tg := range map[string]Target{"plans/A-001.md": TargetFile, "README.md": TargetFile, "bad.yaml": TargetFile, "l/x": TargetLink,
		"cm.md": TargetCaseMismatch, "cc.md": TargetCaseCollision, "esc": TargetEscape, "unr": TargetUnreadable,
		"nest/x": TargetNestedProject, "lim/x": TargetLimit, "dir": TargetNotFile} {
		fs[p] = tg
	}
	return Input{Artifacts: arts, Rejected: []string{"bad.yaml"}}, fs
}

// TestEveryCodeReachable proves each defined code is emitted by some input, so no code is dead.
func TestEveryCodeReachable(t *testing.T) {
	in, fs := everyFault()
	rep := Analyze(in, fs)
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		seen[f.Code] = true
	}
	for _, c := range allCodes {
		if !seen[c] {
			t.Errorf("code %s not emitted", c)
		}
	}
	if len(seen) != len(allCodes) {
		t.Errorf("emitted %d distinct codes, defined %d: %v", len(seen), len(allCodes), fmt.Sprint(seen))
	}
}

// TestNilResolver fails closed: without a port every local target is unreadable, never resolved.
func TestNilResolver(t *testing.T) {
	arts, _ := baseline()
	rep := Analyze(Input{Artifacts: arts}, nil)
	if rep.Summary.Resolved != 1 || rep.Result != ResultInconsistent { // only the dependency edge resolves
		t.Fatalf("%+v %q", rep.Summary, codes(rep))
	}
	for _, f := range rep.Findings {
		if f.Code != CodeTargetUnreadable {
			t.Fatalf("%q", codes(rep))
		}
	}
}

// TestCycleSelection covers SCCs with several cycles, two SCCs, and self-loops inside an SCC.
func TestCycleSelection(t *testing.T) {
	graph := func(edges map[string][]string) Report {
		var arts []Artifact
		for id, deps := range edges {
			arts = append(arts, st("s/"+id+".md", id, deps, local("d.md")))
		}
		return Analyze(Input{Artifacts: arts}, files{"d.md": TargetFile})
	}
	cases := []struct {
		edges map[string][]string
		want  []string
	}{
		// One SCC {A,B,C,D} with cycles A>B>A and A>C>D>A: the shortest through the smallest node wins.
		{map[string][]string{"A-001": {"C-001", "B-001"}, "B-001": {"A-001"}, "C-001": {"D-001"}, "D-001": {"A-001"}},
			[]string{"error REF-DEPENDENCY-CYCLE s/A-001.md /dependencies A-001 cycle=A-001>B-001>A-001"}},
		// Two disjoint SCCs, plus a self-loop inside one of them.
		{map[string][]string{"A-001": {"B-001"}, "B-001": {"A-001", "B-001"}, "X-001": {"Y-001"}, "Y-001": {"Z-001"}, "Z-001": {"X-001"}},
			[]string{"error REF-DEPENDENCY-CYCLE s/A-001.md /dependencies A-001 cycle=A-001>B-001>A-001",
				"error REF-DEPENDENCY-SELF s/B-001.md /dependencies/1 B-001",
				"error REF-DEPENDENCY-CYCLE s/X-001.md /dependencies X-001 cycle=X-001>Y-001>Z-001>X-001"}},
		// Equal-length cycles: breadth-first search over sorted adjacency picks the smaller successor.
		{map[string][]string{"A-001": {"C-001", "B-001"}, "B-001": {"A-001"}, "C-001": {"A-001"}},
			[]string{"error REF-DEPENDENCY-CYCLE s/A-001.md /dependencies A-001 cycle=A-001>B-001>A-001"}},
		// A DAG with a diamond has no cycle.
		{map[string][]string{"A-001": {"B-001", "C-001"}, "B-001": {"D-001"}, "C-001": {"D-001"}, "D-001": {}}, nil},
	}
	for i, c := range cases {
		got := codes(graph(c.edges))
		if !reflect.DeepEqual(got, c.want) && !(len(got) == 0 && len(c.want) == 0) {
			t.Errorf("case %d\n got %q\nwant %q", i, got, c.want)
		}
	}
}

// TestPointerOrder checks numeric pointer segments sort by value and before names.
func TestPointerOrder(t *testing.T) {
	ordered := []string{"", "/dependencies", "/dependencies/2", "/dependencies/10", "/id", "/specifications/0", "/specifications/x"}
	for i := range ordered {
		for j := range ordered {
			if pointerLess(ordered[i], ordered[j]) != (i < j) {
				t.Errorf("pointerLess(%q, %q) wrong", ordered[i], ordered[j])
			}
		}
	}
}
