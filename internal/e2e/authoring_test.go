//go:build !aip_verifier_only

package e2e

// A change driven only by `aip change` commands plus hand-written deliverable files (G1 §8.1): the
// record, the events, the stage entries and the approvals are written by the CLI; the subject and the
// check results come from the harness, as the trusted CI would supply them; `gate check` gives the
// verdict. The same record written by hand gives byte-identical `gate check` output.

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/barisakdas/aip/internal/structural"
)

// authoring is one repository worked through the change commands. Root holds head/ (the checkout),
// trusted/ (the policy as on the protected branch), keys/ (outside head/) and the CI files.
type authoring struct {
	t        *testing.T
	r        *Repo // the harness model: base snapshot, trusted policy, checks, actors
	head     string
	clock    time.Time
	commands int // aip invocations made by the people and agents working the change
	edits    map[string]bool
}

func newAuthoring(t *testing.T, tier string) *authoring {
	t.Helper()
	r := scenario(t, tier, agentVariant("claude-code"))
	a := &authoring{t: t, r: r, head: r.path("head"), clock: time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC), edits: map[string]bool{}}
	for p, c := range r.Head {
		if !strings.HasPrefix(p, r.ChangeDir()+"/") { // the change directory is the commands' (and the deliverables') work
			r.writeFile("head/"+p, []byte(c))
		}
	}
	r.writeFile("trusted/"+policyRel, []byte(r.Policy))
	for _, name := range []string{"approver-one", "approver-two", "approver-three"} {
		der, err := x509.MarshalPKCS8PrivateKey(key(name))
		if err != nil {
			t.Fatal(err)
		}
		r.writeFile("keys/"+name+".pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	return a
}

func (a *authoring) tick() string {
	a.clock = a.clock.Add(time.Minute)
	return a.clock.Format(time.RFC3339)
}

// change runs `aip change <sub...> --repo head --change <id> --at <next minute> <extra...>`.
func (a *authoring) change(sub []string, extra ...string) (int, string) {
	a.t.Helper()
	args := append(append([]string{"change"}, sub...), "--repo", a.head, "--change", a.r.ChangeID, "--at", a.tick())
	code, out, errOut := runCLI(append(args, extra...)...)
	if errOut != "" {
		a.t.Fatalf("%v: stderr %q", args, errOut)
	}
	if strings.Contains(out, "PRIVATE KEY") {
		a.t.Fatal("key material in the output")
	}
	a.commands++
	return code, out
}

func (a *authoring) must(sub []string, extra ...string) string {
	a.t.Helper()
	code, out := a.change(sub, extra...)
	if code != 0 || !strings.Contains(out, "\nwrote .ai/changes/"+a.r.ChangeID+"/") {
		a.t.Fatalf("change %v: exit %d\n%s", sub, code, out)
	}
	return out
}

// deliverable is the one hand edit per stage: the document itself.
func (a *authoring) deliverable(stage, text string) {
	rel := a.r.ChangeDir() + "/" + stage + ".md"
	a.r.writeFile("head/"+rel, []byte(text))
	a.edits[rel] = true
}

func (a *authoring) actor(stage string) string {
	p := agentVariant("claude-code").Of(stage)
	return p.Kind + ":" + p.ID + ":" + p.Tool
}

func sourceArgs(stage string) []string {
	var out []string
	for _, s := range sourcesFor[stage] {
		out = append(out, "--source", s+"@v7@"+digest("source:"+s))
	}
	return out
}

// work claims, writes and submits one stage.
func (a *authoring) work(stage string) {
	a.t.Helper()
	a.must([]string{"claim"}, "--stage", stage, "--actor", a.actor(stage))
	a.deliverable(stage, fmt.Sprintf("# %s for %s\n\nWritten by hand.\n", stage, a.r.ChangeID))
	a.must([]string{"submit"}, append([]string{"--stage", stage, "--actor", a.actor(stage), "--deliverable", stage + ".md"}, sourceArgs(stage)...)...)
}

func (a *authoring) keyFile(approver string) string { return a.r.path("keys/" + approver + ".pem") }

// approve signs one deliverable-bound gate (design phase: no subject needed).
func (a *authoring) approve(gate, approver string) {
	a.t.Helper()
	out := a.must([]string{"approve"}, "--gate", gate, "--approver", approver, "--key", a.keyFile(approver), "--reason", "Read the deliverables")
	if !strings.Contains(out, "\nbrief gate "+gate+" ") {
		a.t.Fatalf("approve %s printed no brief:\n%s", gate, out)
	}
}

// approveTree signs one tree-bound gate against the CI's subject, with the trusted policy.
func (a *authoring) approveTree(gate, approver string) {
	a.t.Helper()
	subject, checks := a.ci()
	a.must([]string{"approve"}, "--gate", gate, "--approver", approver, "--key", a.keyFile(approver), "--reason", "Read the diff",
		"--subject", subject, "--checks", checks, "--policy", a.r.path("trusted/"+policyRel))
}

// headFiles reads the checkout as the CI sees it.
func (a *authoring) headFiles() map[string]string {
	a.t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(a.head, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(a.head, p)
		files[filepath.ToSlash(rel)] = string(b)
		return nil
	})
	if err != nil {
		a.t.Fatal(err)
	}
	return files
}

// ci writes subject.json and checks.json for the checkout as it is now (make-subject, make-checks).
func (a *authoring) ci() (string, string) {
	a.t.Helper()
	subj := a.r.subject(a.headFiles())
	var ids []string
	for id := range a.r.Checks {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	results := []any{}
	for _, id := range ids {
		results = append(results, map[string]any{"checkId": id, "outcome": a.r.Checks[id]})
	}
	a.r.writeJSON("subject.json", subj)
	a.r.writeJSON("checks.json", map[string]any{"schemaVersion": "g1-checks-1", "headTree": subj["headTree"], "results": results})
	return a.r.path("subject.json"), a.r.path("checks.json")
}

// gateCheck is the CI's merge check on the final state, with its own request file.
func (a *authoring) gateCheck() Verdict {
	a.t.Helper()
	a.ci()
	a.r.writeJSON("request.json", map[string]any{"schemaVersion": "g1-request-1", "phase": "merge", "now": a.tick(),
		"policy": "trusted/" + policyRel, "policyPath": policyRel, "repoRoot": "head", "change": "head/" + a.r.ChangeDir(),
		"subject": "subject.json", "checks": "checks.json"})
	return checkRequest(a.t, a.r.path("request.json"))
}

func (a *authoring) start() {
	a.must([]string{"init"}, "--title", "Add order export", "--requester", "human:mehmet")
	a.must([]string{"decision", "add"}, "--kind", "assumption", "--stage", "design", "--text", "Order ids never contain a comma.")
	a.must([]string{"decision", "resolve"}, "--id", "d1", "--status", "accepted", "--resolution", "Confirmed", "--by", "human:mehmet")
}

// TestAuthoringHappyPath: a medium-risk change from init to pass using only change commands and the six
// deliverable files. It also measures the authoring cost (reported in the work package report).
func TestAuthoringHappyPath(t *testing.T) {
	a := newAuthoring(t, "medium")
	a.must([]string{"init"}, "--title", "Add order export", "--requester", "human:mehmet")
	for _, s := range stageOrder {
		a.work(s)
	}
	p := plan("medium")
	a.approve("g-analysis", p["g-analysis"][0])
	a.approve("g-design", p["g-design"][0])
	a.approveTree("g-review", p["g-review"][0])
	a.approveTree("g-final", p["g-final"][0])
	v := a.gateCheck()
	wantPass(t, v)
	if a.commands != 17 || len(a.edits) != 6 {
		t.Fatalf("authoring cost changed: %d change commands, %d hand-edited files", a.commands, len(a.edits))
	}
	// The local convenience form gives the same verdict on the same inputs.
	code, out := a.change([]string{"check"}, "--subject", a.r.path("subject.json"), "--checks", a.r.path("checks.json"),
		"--policy", a.r.path("trusted/"+policyRel))
	if code != 0 || !strings.HasPrefix(out, "aip change check: pass\n") {
		t.Fatalf("change check: %d\n%s", code, out)
	}
	if code, out := a.change([]string{"status"}); code != 0 || !strings.HasPrefix(out, "aip change status: valid\n") {
		t.Fatalf("change status: %d\n%s", code, out)
	}
}

// TestAuthoringReviewReturn: review returns develop; develop and review are reworked by the commands;
// the design approval given before the return still counts, and the change reaches pass.
func TestAuthoringReviewReturn(t *testing.T) {
	a := newAuthoring(t, "medium")
	a.start()
	for _, s := range []string{"analysis", "design", "develop"} {
		a.work(s)
	}
	p := plan("medium")
	a.approve("g-analysis", p["g-analysis"][0])
	a.approve("g-design", p["g-design"][0])
	review := a.actor("review")
	a.must([]string{"claim"}, "--stage", "review", "--actor", review)
	if code, out := a.change([]string{"return"}, "--stage", "review", "--actor", review, "--target", "develop"); code != 4 ||
		!strings.Contains(out, "detail=reason-required") {
		t.Fatalf("return without a reason: %d\n%s", code, out)
	}
	a.must([]string{"return"}, "--stage", "review", "--actor", review, "--target", "develop", "--reason", "A test for empty orders is missing")
	if code, out := a.change([]string{"claim"}, "--stage", "review", "--actor", review); code != 4 || !strings.Contains(out, "detail=dependency:develop") {
		t.Fatalf("claim of review before develop is resubmitted: %d\n%s", code, out)
	}
	a.r.writeFile("head/src/orders/export_test.go", []byte("package orders\n"))
	a.work("develop")
	for _, s := range []string{"review", "qa", "security"} {
		a.work(s)
	}
	a.approveTree("g-review", p["g-review"][0])
	a.approveTree("g-final", p["g-final"][0])
	v := a.gateCheck()
	wantPass(t, v)
	if g := v.gate("g-develop"); g.Returns != 1 {
		t.Fatalf("develop returns %d:\n%s", g.Returns, v.Out)
	}
}

// TestAuthoringSameVerdictAsHandWritten: the record the commands wrote and the same record written by hand
// (other key order, a comment, plain scalars) give byte-identical gate check output on the same inputs.
func TestAuthoringSameVerdictAsHandWritten(t *testing.T) {
	a := newAuthoring(t, "medium")
	a.start()
	for _, s := range stageOrder {
		a.work(s)
	}
	p := plan("medium")
	a.approve("g-analysis", p["g-analysis"][0])
	a.approve("g-design", p["g-design"][0])
	a.approveTree("g-review", p["g-review"][0])
	a.approveTree("g-final", p["g-final"][0])
	v := a.gateCheck()
	wantPass(t, v)
	// Rewrite the record by hand in a copy of the checkout; reuse the CI files and the request unchanged.
	rel := filepath.FromSlash(a.r.ChangeDir() + "/change.yaml")
	written, err := os.ReadFile(filepath.Join(a.head, rel))
	if err != nil {
		t.Fatal(err)
	}
	inst, _, err := structural.LoadArtifact(written, structural.FormYAML)
	if err != nil {
		t.Fatal(err)
	}
	hand := yamlDoc(inst)
	if hand == string(written) {
		t.Fatal("the hand-written form should differ in bytes")
	}
	copyRoot := t.TempDir()
	err = filepath.WalkDir(a.r.Root, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		r, _ := filepath.Rel(a.r.Root, p)
		if e.IsDir() {
			return os.MkdirAll(filepath.Join(copyRoot, r), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(copyRoot, r), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copyRoot, "head", rel), []byte(hand), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, mode := range [][]string{{"gate", "check"}, {"--json", "gate", "check"}} {
		c1, o1, _ := runCLI(append(mode, a.r.path("request.json"))...)
		c2, o2, _ := runCLI(append(mode, filepath.Join(copyRoot, "request.json"))...)
		if c1 != 0 || c1 != c2 || o1 != o2 {
			t.Fatalf("%v: command-written and hand-written records differ:\n%s\n---\n%s", mode, o1, o2)
		}
	}
}
