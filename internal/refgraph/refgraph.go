package refgraph

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
)

// Artifact families, the S6 catalog names.
const (
	FamilyProjectConfig          = "project-config"
	FamilyStory                  = "story"
	FamilySpecificationReference = "specification-reference"
	FamilyRequiredCheck          = "required-check"
)

// Finding codes. They are stable identifiers of the IC-02 revision 5 candidate; see
// .ai/decisions/IC-02-revision-5-validate-references-proposal.md for the table and the rule behind each.
const (
	CodeInputMalformed          = "REF-INPUT-MALFORMED"
	CodeInputIncomplete         = "REF-INPUT-INCOMPLETE"
	CodeIDInvalid               = "REF-ID-INVALID"
	CodeIDDuplicate             = "REF-ID-DUPLICATE"
	CodeDependencyMissing       = "REF-DEPENDENCY-MISSING"
	CodeDependencySelf          = "REF-DEPENDENCY-SELF"
	CodeDependencyCycle         = "REF-DEPENDENCY-CYCLE"
	CodeKindInvalid             = "REF-KIND-INVALID"
	CodeKindNotAllowed          = "REF-KIND-NOT-ALLOWED"
	CodeIssueInvalid            = "REF-ISSUE-INVALID"
	CodeIssueNotResolved        = "REF-ISSUE-NOT-RESOLVED"
	CodeSpecificationsIssueOnly = "REF-SPECIFICATIONS-ISSUE-ONLY"
	CodePathInvalid             = "REF-PATH-INVALID"
	CodePathAbsolute            = "REF-PATH-ABSOLUTE"
	CodePathBackslash           = "REF-PATH-BACKSLASH"
	CodePathTraversal           = "REF-PATH-TRAVERSAL"
	CodePathDeviceName          = "REF-PATH-DEVICE-NAME"
	CodePathVCS                 = "REF-PATH-VCS"
	CodePathNotStandards        = "REF-PATH-NOT-STANDARDS"
	CodePathLink                = "REF-PATH-LINK"
	CodePathCaseMismatch        = "REF-PATH-CASE-MISMATCH"
	CodePathCaseCollision       = "REF-PATH-CASE-COLLISION"
	CodePathEscape              = "REF-PATH-ESCAPE"
	CodeReferenceCaseCollision  = "REF-REFERENCE-CASE-COLLISION"
	CodeTargetMissing           = "REF-TARGET-MISSING"
	CodeTargetNotFile           = "REF-TARGET-NOT-FILE"
	CodeTargetUnreadable        = "REF-TARGET-UNREADABLE"
	CodeTargetWrongFamily       = "REF-TARGET-WRONG-FAMILY"
	CodeTargetNotArtifact       = "REF-TARGET-NOT-ARTIFACT"
	CodeTargetInvalid           = "REF-TARGET-INVALID"
	CodeLimitEntries            = "REF-LIMIT-ENTRIES"
	CodeLimitFindings           = "REF-LIMIT-FINDINGS"
	CodeLimitCycle              = "REF-LIMIT-CYCLE"
	CodeUndefined               = "REF-UNDEFINED-BY-CONTRACT"
)

// Reasons. ReasonUnresolvedIssue is the D6.2 token; the others name the contract gap behind a
// REF-UNDEFINED-BY-CONTRACT finding.
const (
	ReasonUnresolvedIssue = "unresolved-issue"
	ReasonDuplicateTarget = "duplicate-target-id"
	ReasonNestedProject   = "nested-project-boundary"
	ReasonVCSBoundary     = "vcs-boundary"
	ReasonCrossFamilyID   = "cross-family-id-case-fold"
	ReasonUnknownFamily   = "unknown-family"
)

// Severities.
const (
	SeverityError  = "error"
	SeverityNotice = "notice"
)

// Edge statuses. not_resolved is a reference that is unresolved by design (D6.2): it is never
// accepted as resolved and satisfies no gate (D6.3).
const (
	StatusResolved    = "resolved"
	StatusNotResolved = "not_resolved"
	StatusRejected    = "rejected"
)

// Edge kinds: which field a reference comes from.
const (
	KindDependency      = "dependency"       // story /dependencies/<i> (FC F15)
	KindSpecification   = "specification"    // story /specifications/<i> (FC F18)
	KindBinding         = "binding"          // specification-reference /binding (FD F22)
	KindPolicyReference = "policy-reference" // required-check /policyReference (FE F29)
	KindRequiredCheck   = "required-check"   // project-config /requiredChecks/<i> (FB F06)
	KindCanonicalPolicy = "canonical-policy" // project-config /canonicalPolicy/<i> (FB F05)
	KindRiskPolicy      = "risk-policy"      // project-config /riskPolicy (FB F09)
)

// Target is what the file system holds at one portable path, as the Resolver reports it.
type Target int

const (
	TargetFile          Target = iota // a regular file reached through exact-case, link-free plain directories
	TargetMissing                     // no entry with that exact or case-folded name; or a segment before the last is not a directory
	TargetNotFile                     // the entry is a directory or not a regular file (D4.6)
	TargetLink                        // a symlink, junction or other reparse point lies on the path (D4.4)
	TargetCaseMismatch                // only a differently cased entry exists (D4.5)
	TargetCaseCollision               // the directory holds several entries equal under case folding (D4.5)
	TargetEscape                      // the path would leave the project root (D4.3)
	TargetUnreadable                  // a directory on the path could not be listed
	TargetNestedProject               // the path enters a directory holding its own aip.yaml
	TargetVCSBoundary                 // the path enters a directory holding .git, .hg or .svn
	TargetLimit                       // the resolver's listing bound was reached
)

// Resolver is the file-system port. Resolve is given only paths that passed the D4.2 grammar.
type Resolver interface {
	Resolve(path string) Target
}

// ResolverFunc adapts a function to Resolver.
type ResolverFunc func(path string) Target

// Resolve calls f.
func (f ResolverFunc) Resolve(path string) Target { return f(path) }

// Artifact is one structurally valid project artifact: its portable project-relative path, its S6
// family and its JSON-model instance.
type Artifact struct {
	Path     string
	Family   string
	Instance map[string]any
}

// Input is everything Analyze reads besides the Resolver.
type Input struct {
	Artifacts []Artifact
	// Rejected lists the project-relative paths of candidate artifacts that did not pass structural
	// validation. Their content is never used; a reference to one is REF-TARGET-INVALID, and any entry
	// makes the analysis incomplete (REF-INPUT-INCOMPLETE).
	Rejected []string
}

// Edge is one reference. Target is the referenced ID or portable path, or "" when the value failed
// its grammar or is an issue URL (A10: input values are echoed only when grammar-bounded).
type Edge struct {
	From    string `json:"from"`
	Pointer string `json:"pointer"`
	Kind    string `json:"kind"`
	Target  string `json:"target"`
	Status  string `json:"status"`
	Reason  string `json:"reason"`
}

// Output bounds. A report lists at most MaxFindings findings; the rest are counted in the Summary and
// replaced by one REF-LIMIT-FINDINGS notice. A cycle longer than MaxCycleIDs story IDs is listed by its
// first MaxCycleIDs IDs only, with CycleLength and CycleTruncated set and a REF-LIMIT-CYCLE notice, so
// no input can make one finding or one report grow with the size of the graph.
const (
	MaxFindings = 1000
	MaxCycleIDs = 32
)

// Finding is one diagnostic. Path is the artifact it is located in ("" for project-wide findings),
// Pointer the JSON pointer inside that artifact. Cycle lists the story IDs of a dependency cycle,
// first ID repeated at the end, so each adjacent pair is an offending edge. A cycle of more than
// MaxCycleIDs IDs is cut to its first MaxCycleIDs IDs (not closed); CycleLength then holds the number of
// IDs (and edges) of the whole cycle and CycleTruncated is true. Both are absent on a complete cycle.
type Finding struct {
	Code           string   `json:"code"`
	Severity       string   `json:"severity"`
	Path           string   `json:"path"`
	Pointer        string   `json:"pointer"`
	Target         string   `json:"target"`
	Reason         string   `json:"reason"`
	Cycle          []string `json:"cycle,omitempty"`
	CycleLength    int      `json:"cycleLength,omitempty"`
	CycleTruncated bool     `json:"cycleTruncated,omitempty"`
}

// Summary counts edges by status and findings by severity.
type Summary struct {
	Edges       int `json:"edges"`
	Resolved    int `json:"resolved"`
	NotResolved int `json:"notResolved"`
	Rejected    int `json:"rejected"`
	Errors      int `json:"errors"`
	Notices     int `json:"notices"`
}

// Report is the outcome. Result is "consistent" without error findings, else "inconsistent".
// Consistent means only that no reference rule found a fault; it is never authority, lifecycle,
// dependency satisfaction or closure.
type Report struct {
	Result   string    `json:"result"`
	Summary  Summary   `json:"summary"`
	Edges    []Edge    `json:"edges"`
	Findings []Finding `json:"findings"`
}

// Report results.
const (
	ResultConsistent   = "consistent"
	ResultInconsistent = "inconsistent"
)

type analysis struct {
	r         Resolver
	resolved  map[string]Target
	byPath    map[string]string // valid artifact path -> family (first by sort order)
	rejected  map[string]bool
	stories   map[string][]string // story ID -> artifact paths
	checks    map[string][]string // check ID -> artifact paths
	deps      map[string][]string // story ID -> dependency targets (resolved or ambiguous, not self)
	edges     []Edge
	findings  []Finding
	localRefs []int // indexes into edges of grammar-valid local references
}

func (a *analysis) find(code, severity, path, pointer, target, reason string) {
	a.findings = append(a.findings, Finding{Code: code, Severity: severity, Path: path, Pointer: pointer, Target: target, Reason: reason})
}

func (a *analysis) fail(path, pointer, code string) {
	a.find(code, SeverityError, path, pointer, "", "")
}

// edge records a reference and, unless it is resolved, the finding that explains it.
func (a *analysis) edge(from, pointer, kind, target, status, code, reason string) int {
	why := code
	if code == CodeUndefined || code == CodeIssueNotResolved {
		why = reason
	}
	a.edges = append(a.edges, Edge{From: from, Pointer: pointer, Kind: kind, Target: target, Status: status, Reason: why})
	switch status {
	case StatusRejected:
		a.find(code, SeverityError, from, pointer, target, reason)
	case StatusNotResolved:
		a.find(code, SeverityNotice, from, pointer, target, reason)
	}
	return len(a.edges) - 1
}

// sortKey orders artifacts by path, family and canonical instance bytes, so the input order never
// matters (encoding/json writes map keys sorted). ok is false when the instance holds a value that is
// not in the JSON model (a NaN, a function, a channel, a cyclic map): such an artifact has no canonical
// bytes, so Analyze never reads it (REF-INPUT-MALFORMED) and its order among equals cannot matter.
func sortKey(x Artifact) (key string, ok bool) {
	b, err := json.Marshal(x.Instance)
	if err != nil {
		return x.Path + "\x00" + x.Family + "\x00", false
	}
	return x.Path + "\x00" + x.Family + "\x00" + string(b), true
}

// Analyze runs every reference rule over in and returns a deterministic Report: the same artifacts
// and resolver answers in any order give identical output. It never panics on any instance shape.
func Analyze(in Input, r Resolver) Report {
	arts := make([]Artifact, len(in.Artifacts))
	copy(arts, in.Artifacts)
	keys := make([]string, len(arts))
	order := make([]int, 0, len(arts))
	var malformed []string
	for i := range arts {
		k, ok := sortKey(arts[i])
		if !ok {
			malformed = append(malformed, arts[i].Path)
			continue
		}
		keys[i] = k
		order = append(order, i)
	}
	sort.SliceStable(order, func(i, j int) bool { return keys[order[i]] < keys[order[j]] })
	sorted := make([]Artifact, len(order))
	for i, k := range order {
		sorted[i] = arts[k]
	}

	a := &analysis{r: r, resolved: map[string]Target{}, byPath: map[string]string{}, rejected: map[string]bool{},
		stories: map[string][]string{}, checks: map[string][]string{}, deps: map[string][]string{}}
	for _, p := range in.Rejected {
		a.rejected[p] = true
	}
	// An artifact without canonical bytes is treated as rejected input: its content is never read, a
	// reference to its path is REF-TARGET-INVALID (unless a readable artifact holds the same path), and
	// the analysis is incomplete.
	for _, p := range malformed {
		a.rejected[p] = true
		a.fail(p, "", CodeInputMalformed)
	}
	for _, x := range sorted {
		if _, seen := a.byPath[x.Path]; !seen {
			a.byPath[x.Path] = x.Family
		}
	}
	// Pass 1: identities (D4.1, FE F25).
	for _, x := range sorted {
		switch x.Family {
		case FamilyStory:
			a.identity(x, storyID, a.stories)
		case FamilyRequiredCheck:
			a.identity(x, checkID, a.checks)
		}
	}
	a.duplicates(a.stories)
	a.duplicates(a.checks)
	a.crossFamily()
	// Pass 2: references, in artifact order and field order.
	for _, x := range sorted {
		switch x.Family {
		case FamilyStory:
			a.story(x)
		case FamilySpecificationReference:
			a.reference(x, x.Instance["binding"], true, "/binding", KindBinding, true, false)
		case FamilyRequiredCheck:
			a.reference(x, x.Instance["policyReference"], true, "/policyReference", KindPolicyReference, false, false)
		case FamilyProjectConfig:
			a.list(x, "requiredChecks", true, KindRequiredCheck, false)
			a.list(x, "canonicalPolicy", false, KindCanonicalPolicy, true)
			a.reference(x, x.Instance["riskPolicy"], true, "/riskPolicy", KindRiskPolicy, false, true)
		default:
			a.find(CodeUndefined, SeverityError, x.Path, "", "", ReasonUnknownFamily)
		}
	}
	a.caseCollisions()
	a.cycles()
	if len(in.Rejected) > 0 || len(malformed) > 0 {
		a.find(CodeInputIncomplete, SeverityNotice, "", "", "", "")
	}
	return a.report()
}

func (a *analysis) identity(x Artifact, valid func(string) bool, into map[string][]string) {
	raw, present := x.Instance["id"]
	id, ok := raw.(string)
	switch {
	case !present || !ok:
		a.fail(x.Path, "/id", CodeInputMalformed)
	case !valid(id):
		a.fail(x.Path, "/id", CodeIDInvalid)
	default:
		into[id] = append(into[id], x.Path)
	}
}

// duplicates reports every artifact holding an ID that another artifact of the family also holds.
func (a *analysis) duplicates(ids map[string][]string) {
	for id, paths := range ids {
		if len(paths) > 1 {
			for _, p := range paths {
				a.find(CodeIDDuplicate, SeverityError, p, "/id", id, "")
			}
		}
	}
}

// crossFamily reports a story ID and a check ID equal under case folding. Exact equality is impossible
// (the grammars share no letter case); whether the two families share one namespace is not decided
// by D4.1 or FE F25, so this is reported as undefined rather than accepted or rejected by choice.
func (a *analysis) crossFamily() {
	for c, checkPaths := range a.checks {
		storyPaths, clash := a.stories[strings.ToUpper(c)]
		if !clash {
			continue
		}
		for _, p := range checkPaths {
			a.find(CodeUndefined, SeverityError, p, "/id", c, ReasonCrossFamilyID)
		}
		for _, p := range storyPaths {
			a.find(CodeUndefined, SeverityError, p, "/id", strings.ToUpper(c), ReasonCrossFamilyID)
		}
	}
}

func (a *analysis) story(x Artifact) {
	self, _ := x.Instance["id"].(string)
	if !storyID(self) {
		self = ""
	}
	if raw, ok := x.Instance["dependencies"].([]any); !ok {
		a.fail(x.Path, "/dependencies", CodeInputMalformed)
	} else {
		for i, v := range raw {
			ptr := "/dependencies/" + strconv.Itoa(i)
			dep, ok := v.(string)
			switch {
			case !ok:
				a.edge(x.Path, ptr, KindDependency, "", StatusRejected, CodeInputMalformed, "")
			case !storyID(dep):
				a.edge(x.Path, ptr, KindDependency, "", StatusRejected, CodeIDInvalid, "")
			case dep == self:
				a.edge(x.Path, ptr, KindDependency, dep, StatusRejected, CodeDependencySelf, "")
			case len(a.stories[dep]) == 0:
				a.edge(x.Path, ptr, KindDependency, dep, StatusRejected, CodeDependencyMissing, "")
			case len(a.stories[dep]) > 1:
				// Which of several artifacts with one ID an edge reaches is undefined; the duplicate
				// itself is REF-ID-DUPLICATE. The edge still joins the ID graph for cycle detection.
				a.edge(x.Path, ptr, KindDependency, dep, StatusRejected, CodeUndefined, ReasonDuplicateTarget)
				a.addDep(self, dep)
			default:
				a.edge(x.Path, ptr, KindDependency, dep, StatusResolved, "", "")
				a.addDep(self, dep)
			}
		}
	}
	raw, ok := x.Instance["specifications"].([]any)
	if !ok {
		a.fail(x.Path, "/specifications", CodeInputMalformed)
		return
	}
	issues := 0
	for i, v := range raw {
		if a.reference(x, v, true, "/specifications/"+strconv.Itoa(i), KindSpecification, true, false) {
			issues++
		}
	}
	if len(raw) > 0 && issues == len(raw) {
		a.find(CodeSpecificationsIssueOnly, SeverityNotice, x.Path, "/specifications", "", ReasonUnresolvedIssue)
	}
}

func (a *analysis) addDep(from, to string) {
	if from != "" {
		a.deps[from] = append(a.deps[from], to)
	}
}

// list handles an array of references; a required array must be present.
func (a *analysis) list(x Artifact, field string, required bool, kind string, standards bool) {
	raw, present := x.Instance[field]
	if !present && !required {
		return
	}
	items, ok := raw.([]any)
	if !ok {
		a.fail(x.Path, "/"+field, CodeInputMalformed)
		return
	}
	for i, v := range items {
		a.reference(x, v, true, "/"+field+"/"+strconv.Itoa(i), kind, false, standards)
	}
}

// reference checks one tagged reference (D4.7 local, D6.1 issue) and resolves a local one. It returns
// true for a well-formed issue reference. Every caller passes a required position (a required field or
// an array item), so an absent or null value is malformed input.
func (a *analysis) reference(x Artifact, v any, required bool, ptr, kind string, allowIssue, standards bool) bool {
	if v == nil && required {
		a.edge(x.Path, ptr, kind, "", StatusRejected, CodeInputMalformed, "")
		return false
	}
	obj, ok := v.(map[string]any)
	if !ok {
		a.edge(x.Path, ptr, kind, "", StatusRejected, CodeKindInvalid, "")
		return false
	}
	switch obj["kind"] {
	case "issue":
		if !allowIssue {
			// FE F29 (policyReference), FB F05/F06/F09: local references only.
			a.edge(x.Path, ptr, kind, "", StatusRejected, CodeKindNotAllowed, "")
			return false
		}
		u, ok := obj["url"].(string)
		// D6.1: exactly {kind, url}; D6.4: snapshot/trusted/approved/verified are rejected like any
		// other extra property.
		if !ok || len(obj) != 2 || !issueURL(u) {
			a.edge(x.Path, ptr, kind, "", StatusRejected, CodeIssueInvalid, "")
			return false
		}
		a.edge(x.Path, ptr, kind, "", StatusNotResolved, CodeIssueNotResolved, ReasonUnresolvedIssue)
		return true
	case "local":
		p, ok := obj["path"].(string)
		if !ok || len(obj) != 2 {
			a.edge(x.Path, ptr, kind, "", StatusRejected, CodeKindInvalid, "")
			return false
		}
		if code := pathCode(p); code != "" {
			a.edge(x.Path, ptr, kind, "", StatusRejected, code, "")
			return false
		}
		if standards && !strings.HasPrefix(p, standardsPrefix) {
			a.edge(x.Path, ptr, kind, p, StatusRejected, CodePathNotStandards, "")
			return false
		}
		a.local(x.Path, ptr, kind, p)
		return false
	default:
		a.edge(x.Path, ptr, kind, "", StatusRejected, CodeKindInvalid, "")
		return false
	}
}

// local resolves one grammar-valid path through the Resolver (once per path) and, for an aip.yaml
// requiredChecks entry, checks the target's family (FB F06).
func (a *analysis) local(from, ptr, kind, p string) {
	t, seen := a.resolved[p]
	if !seen && a.r != nil {
		t = a.r.Resolve(p)
		a.resolved[p] = t
	} else if !seen {
		t = TargetUnreadable
	}
	code, reason := "", ""
	switch t {
	case TargetFile:
		if kind == KindRequiredCheck {
			family, valid := a.byPath[p]
			switch {
			case valid && family == FamilyRequiredCheck:
			case valid:
				code = CodeTargetWrongFamily
			case a.rejected[p]:
				code = CodeTargetInvalid
			default:
				code = CodeTargetNotArtifact
			}
		}
	case TargetMissing:
		code = CodeTargetMissing
	case TargetNotFile:
		code = CodeTargetNotFile
	case TargetLink:
		code = CodePathLink
	case TargetCaseMismatch:
		code = CodePathCaseMismatch
	case TargetCaseCollision:
		code = CodePathCaseCollision
	case TargetEscape:
		code = CodePathEscape
	case TargetNestedProject:
		code, reason = CodeUndefined, ReasonNestedProject
	case TargetVCSBoundary:
		code, reason = CodeUndefined, ReasonVCSBoundary
	case TargetLimit:
		code = CodeLimitEntries
	default:
		code = CodeTargetUnreadable
	}
	status := StatusResolved
	if code != "" {
		status = StatusRejected
	}
	i := a.edge(from, ptr, kind, p, status, code, reason)
	a.localRefs = append(a.localRefs, i)
}

// caseCollisions reports distinct reference paths that are equal under case folding (D4.5): on a
// case-insensitive file system they would name one file, on others two.
func (a *analysis) caseCollisions() {
	groups := map[string]map[string]bool{}
	for _, i := range a.localRefs {
		p := a.edges[i].Target
		k := strings.ToLower(p)
		if groups[k] == nil {
			groups[k] = map[string]bool{}
		}
		groups[k][p] = true
	}
	for _, i := range a.localRefs {
		e := a.edges[i]
		if len(groups[strings.ToLower(e.Target)]) > 1 {
			a.find(CodeReferenceCaseCollision, SeverityError, e.From, e.Pointer, e.Target, "")
		}
	}
}

// cycles reports one canonical cycle per strongly connected component of two or more story IDs.
// Self-dependencies are REF-DEPENDENCY-SELF and never enter the graph.
func (a *analysis) cycles() {
	nodes := make([]string, 0, len(a.stories))
	for id := range a.stories {
		nodes = append(nodes, id)
	}
	sort.Strings(nodes)
	adj := make(map[string][]string, len(a.deps))
	for from, tos := range a.deps {
		u := append([]string(nil), tos...)
		sort.Strings(u)
		out := u[:0]
		for i, t := range u {
			if i == 0 || t != u[i-1] {
				out = append(out, t)
			}
		}
		adj[from] = out
	}
	for _, comp := range components(nodes, adj) {
		if len(comp) < 2 {
			continue
		}
		cycle := canonicalCycle(comp, adj)
		path := a.stories[cycle[0]][0]
		f := Finding{Code: CodeDependencyCycle, Severity: SeverityError, Path: path, Pointer: "/dependencies",
			Target: cycle[0], Cycle: cycle}
		if n := len(cycle) - 1; n > MaxCycleIDs {
			f.Cycle, f.CycleLength, f.CycleTruncated = cycle[:MaxCycleIDs:MaxCycleIDs], n, true
			a.find(CodeLimitCycle, SeverityNotice, path, "/dependencies", cycle[0], "")
		}
		a.findings = append(a.findings, f)
	}
}

// components is Tarjan's algorithm, iterative so that deep graphs cannot exhaust the stack. nodes is
// sorted and every adjacency list is sorted, so the output is deterministic.
func components(nodes []string, adj map[string][]string) [][]string {
	index, low := map[string]int{}, map[string]int{}
	onStack := map[string]bool{}
	var stack []string
	var out [][]string
	next := 0
	type frame struct {
		v string
		i int
	}
	visit := func(v string) {
		index[v], low[v] = next, next
		next++
		stack = append(stack, v)
		onStack[v] = true
	}
	for _, s := range nodes {
		if _, seen := index[s]; seen {
			continue
		}
		visit(s)
		call := []frame{{s, 0}}
		for len(call) > 0 {
			top := len(call) - 1
			v := call[top].v
			if call[top].i < len(adj[v]) {
				w := adj[v][call[top].i]
				call[top].i++
				if _, seen := index[w]; !seen {
					visit(w)
					call = append(call, frame{w, 0})
				} else if onStack[w] && index[w] < low[v] {
					low[v] = index[w]
				}
				continue
			}
			call = call[:top]
			if top > 0 {
				if p := call[top-1].v; low[v] < low[p] {
					low[p] = low[v]
				}
			}
			if low[v] == index[v] {
				var comp []string
				for {
					w := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					onStack[w] = false
					comp = append(comp, w)
					if w == v {
						break
					}
				}
				out = append(out, comp)
			}
		}
	}
	return out
}

// canonicalCycle returns a shortest cycle through the component's smallest ID, found by breadth-first
// search over sorted adjacency, written from that ID (so it is the lexicographically smallest
// rotation of itself) and closed by repeating it.
func canonicalCycle(comp []string, adj map[string][]string) []string {
	in := make(map[string]bool, len(comp))
	start := comp[0]
	for _, v := range comp {
		in[v] = true
		if v < start {
			start = v
		}
	}
	parent := map[string]string{}
	seen := map[string]bool{start: true}
	queue := []string{start}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		for _, w := range adj[u] {
			if !in[w] {
				continue
			}
			if w == start {
				rev := []string{u}
				for x := u; x != start; {
					x = parent[x]
					rev = append(rev, x)
				}
				cycle := make([]string, 0, len(rev)+1)
				for i := len(rev) - 1; i >= 0; i-- {
					cycle = append(cycle, rev[i])
				}
				return append(cycle, start)
			}
			if !seen[w] {
				seen[w] = true
				parent[w] = u
				queue = append(queue, w)
			}
		}
	}
	return []string{start, start} // unreachable for a component of two or more nodes
}

func (a *analysis) report() Report {
	sort.SliceStable(a.edges, func(i, j int) bool {
		x, y := a.edges[i], a.edges[j]
		if x.From != y.From {
			return x.From < y.From
		}
		return pointerLess(x.Pointer, y.Pointer)
	})
	f := a.findings
	sort.Slice(f, func(i, j int) bool { return findingLess(f[i], f[j]) })
	out := make([]Finding, 0, len(f))
	for i, x := range f {
		if i > 0 && findingEqual(x, f[i-1]) {
			continue
		}
		out = append(out, x)
	}
	rep := Report{Result: ResultConsistent, Edges: a.edges}
	if rep.Edges == nil {
		rep.Edges = []Edge{}
	}
	rep.Summary.Edges = len(a.edges)
	for _, e := range a.edges {
		switch e.Status {
		case StatusResolved:
			rep.Summary.Resolved++
		case StatusNotResolved:
			rep.Summary.NotResolved++
		default:
			rep.Summary.Rejected++
		}
	}
	// The Summary counts every finding, listed or not, so the result never depends on what is cut.
	for _, x := range out {
		if x.Severity == SeverityError {
			rep.Summary.Errors++
		} else {
			rep.Summary.Notices++
		}
	}
	if len(out) > MaxFindings {
		// Errors sort first, so the listed part keeps as many errors as fit.
		out = append(out[:MaxFindings:MaxFindings], Finding{Code: CodeLimitFindings, Severity: SeverityNotice})
		rep.Summary.Notices++
	}
	rep.Findings = out
	if rep.Summary.Errors > 0 {
		rep.Result = ResultInconsistent
	}
	return rep
}

// pointerLess orders JSON pointers segment by segment: array indexes (decimal digits) by value and
// before any name, names by bytes. So /dependencies/2 precedes /dependencies/10, and the order is total.
func pointerLess(x, y string) bool {
	xs, ys := strings.Split(x, "/"), strings.Split(y, "/")
	for i := 0; i < len(xs) && i < len(ys); i++ {
		if xs[i] == ys[i] {
			continue
		}
		xn, xok := index(xs[i])
		yn, yok := index(ys[i])
		switch {
		case xok && yok && xn != yn:
			return xn < yn
		case xok != yok:
			return xok
		}
		return xs[i] < ys[i]
	}
	return len(xs) < len(ys)
}

// index parses an array-index pointer segment (digits only, bounded so it cannot overflow).
func index(s string) (int, bool) {
	if s == "" || len(s) > 9 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if !digit(s[i]) {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, true
}

// findingLess orders errors before notices, then by path, pointer, code, target, reason and cycle.
func findingLess(x, y Finding) bool {
	switch {
	case x.Severity != y.Severity:
		return x.Severity == SeverityError
	case x.Path != y.Path:
		return x.Path < y.Path
	case x.Pointer != y.Pointer:
		return pointerLess(x.Pointer, y.Pointer)
	case x.Code != y.Code:
		return x.Code < y.Code
	case x.Target != y.Target:
		return x.Target < y.Target
	case x.Reason != y.Reason:
		return x.Reason < y.Reason
	}
	return strings.Join(x.Cycle, ">") < strings.Join(y.Cycle, ">")
}

func findingEqual(x, y Finding) bool {
	return x.Code == y.Code && x.Severity == y.Severity && x.Path == y.Path && x.Pointer == y.Pointer &&
		x.Target == y.Target && x.Reason == y.Reason && strings.Join(x.Cycle, ">") == strings.Join(y.Cycle, ">")
}
