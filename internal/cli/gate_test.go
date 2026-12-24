package cli

// G1 commands (IC-02 revision 4, ic02-cli-4): grammar, exits, envelopes and golden bytes. Request
// trees are built in temporary directories by internal/g1/g1test with keys derived from fixed seeds
// at run time; no key is stored in the repository.

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/barisakdas/aip/internal/g1"
	"github.com/barisakdas/aip/internal/g1/g1test"
	"github.com/barisakdas/aip/internal/govern"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestGateGrammar(t *testing.T) {
	for _, h := range []struct {
		args  []string
		topic string
		text  string
	}{
		{[]string{"help", "gate"}, "gate", gateHelp},
		{[]string{"gate", "--help"}, "gate", gateHelp},
		{[]string{"gate", "check", "--help"}, "gate", gateHelp},
		{[]string{"gate", "subject", "--help"}, "gate", gateHelp},
		{[]string{"gate", "status", "--help"}, "gate", gateHelp},
		{[]string{"gate", "event", "--help"}, "gate", gateHelp},
		{[]string{"help", "approval"}, "approval", approvalHelp},
		{[]string{"approval", "--help"}, "approval", approvalHelp},
		{[]string{"approval", "sign", "--help"}, "approval", approvalHelp},
	} {
		if code, out, errOut := runCLI(t, h.args...); code != 0 || out != h.text || errOut != "" {
			t.Fatalf("%q: %d %q %q", h.args, code, out, errOut)
		}
		code, out, _ := runCLI(t, append([]string{"--json"}, h.args...)...)
		var e struct {
			Data helpData `json:"data"`
		}
		if code != 0 || json.Unmarshal([]byte(out), &e) != nil || e.Data.Topic != h.topic || e.Data.Text != h.text {
			t.Fatalf("%q json: %q", h.args, out)
		}
	}
	for _, a := range [][]string{
		{"gate"}, {"gate", "check"}, {"gate", "subject"}, {"gate", "status"}, {"gate", "event"}, {"gate", "event", "x.yaml"}, {"approval"}, {"approval", "sign"}, {"gate", "check", "x.yaml"},
		{"gate", "check", "x.JSON"}, {"gate", "check", "a.json", "b.json"}, {"gate", "bogus", "x.json"}, {"gate", "sign", "x.json"},
		{"approval", "check", "x.json"}, {"gate", "check", "--", "--help"}, {"gate", "check", "-x.json"}, {"help", "gate", "check"},
		{"Gate", "check", "x.json"}, {"gate", "check", ""},
	} {
		if code, out, errOut := runCLI(t, a...); code != 2 || out != "" || errOut != gInvalidText {
			t.Fatalf("%q: %d %q %q", a, code, out, errOut)
		}
	}
	// "--" before the operand is accepted.
	if code, out, _ := runCLI(t, "gate", "check", "--", "missing.json"); code != 4 || !strings.HasPrefix(out, "aip gate check: blocked\n") {
		t.Fatalf("-- operand: %d %q", code, out)
	}
}

type gateEnvelope struct {
	Contract string          `json:"cliContract"`
	Command  string          `json:"command"`
	OK       bool            `json:"ok"`
	Data     json.RawMessage `json:"data"`
	Error    *diagnostic     `json:"error"`
}

func envelopeOf(t *testing.T, s string) gateEnvelope {
	t.Helper()
	var e gateEnvelope
	if err := json.Unmarshal([]byte(s), &e); err != nil || strings.Count(s, "\n") != 1 {
		t.Fatalf("envelope %q: %v", s, err)
	}
	return e
}

// The real flow through the CLI: gate subject -> approval sign (stdout is the document) -> commit the
// approvals (new headCommit/headTree, same contentTree) -> gate check passes.
func TestGateFlowThroughCLI(t *testing.T) {
	tr := g1test.New(t)
	req := tr.Write()

	code, out, _ := runCLI(t, "--json", "gate", "subject", req)
	e := envelopeOf(t, out)
	var rep subjectData
	if code != 0 || !e.OK || e.Error != nil || e.Contract != "ic02-cli-4" || e.Command != "gate subject" || json.Unmarshal(e.Data, &rep) != nil ||
		rep.Result != "complete" || len(rep.Gates) != 4 {
		t.Fatalf("subject: %d %s", code, out)
	}

	code, out, _ = runCLI(t, "gate", "check", req)
	if code != 4 || !strings.HasPrefix(out, "aip gate check: blocked\n") || !strings.HasSuffix(out, g1Trailer) {
		t.Fatalf("blocked: %d %q", code, out)
	}

	for _, ga := range [][2]string{{"g-design", "ayse"}, {"g-review", "burak"}, {"g-final", "ayse"}} {
		code, out, errOut := runCLI(t, "approval", "sign", tr.SignRequest(ga[0], ga[1], "", nil))
		if code != 0 || errOut != "" || !strings.HasPrefix(out, `{"schemaVersion":"g1-approval-1"`) || strings.Count(out, "\n") != 1 {
			t.Fatalf("sign %v: %d %q %q", ga, code, out, errOut)
		}
		if strings.Contains(out, "PRIVATE") {
			t.Fatal("key material printed")
		}
		tr.AddApproval(ga[0]+".json", []byte(out))
	}
	paths := tr.Subject["changedPaths"].([]any)
	for _, g := range []string{"g-design", "g-review", "g-final"} {
		paths = append(paths, map[string]any{"status": "A", "path": g1test.ChangeRel + "/approvals/" + g + ".json"})
	}
	tr.Subject["changedPaths"] = paths
	tr.Subject["headCommit"] = strings.Repeat("5", 40)
	tr.Subject["headTree"] = strings.Repeat("6", 40)
	tr.Checks["headTree"] = strings.Repeat("6", 40)
	tr.Write()

	code, out, _ = runCLI(t, "--json", "gate", "check", req)
	e = envelopeOf(t, out)
	var r govern.Result
	if code != 0 || !e.OK || e.Error != nil || e.Command != "gate check" || json.Unmarshal(e.Data, &r) != nil || r.Result != "pass" {
		t.Fatalf("pass: %d %s", code, out)
	}
	if strings.Contains(out, tr.Root) || strings.Contains(out, "request.json") {
		t.Fatalf("file system path echoed: %s", out)
	}

	// A refused signature: exit 4, ok false, no document.
	code, out, _ = runCLI(t, "--json", "approval", "sign", tr.SignRequest("g-design", "mallory", "ayse", nil))
	e = envelopeOf(t, out)
	var ref signRefusal
	if code != 4 || e.OK || e.Error == nil || e.Error.Code != "validation_failed" || json.Unmarshal(e.Data, &ref) != nil || ref.Signed ||
		len(ref.Findings) != 1 || ref.Findings[0].Code != g1.CodeSignApproverUnknown {
		t.Fatalf("refusal: %d %s", code, out)
	}
	code, out, _ = runCLI(t, "approval", "sign", tr.SignRequest("g-design", "mallory", "ayse", nil))
	if code != 4 || out != "aip approval sign: refused\nfinding SIGN-APPROVER-UNKNOWN ref=sign-request\nsigned: false\n" {
		t.Fatalf("refusal text: %d %q", code, out)
	}
	// An incomplete subject (a missing deliverable): exit 4.
	os.Remove(tr.ChangeDir() + "/impl.md")
	if code, out, _ := runCLI(t, "gate", "subject", req); code != 4 || !strings.HasPrefix(out, "aip gate subject: incomplete\n") {
		t.Fatalf("incomplete subject: %d %q", code, out)
	}
}

// Golden bytes for one blocked and one passing design-phase check, in both modes. Keys come from fixed
// seeds, so digests and signatures are stable.
func TestGateGolden(t *testing.T) {
	tr := g1test.New(t)
	tr.Design()
	req := tr.Write()
	runGolden(t, []string{"gate", "check", req}, 4, gateBlockedText)
	runGolden(t, []string{"--json", "gate", "check", req}, 4, gateBlockedJSON)
	code, doc, _ := runCLI(t, "approval", "sign", tr.SignRequest("g-design", "ayse", "", nil))
	if code != 0 || doc != gateApprovalDoc {
		t.Fatalf("approval document:\n%q\nwant\n%q", doc, gateApprovalDoc)
	}
	tr.AddApproval("g-design.json", []byte(doc))
	runGolden(t, []string{"gate", "check", req}, 0, gatePassText)
	runGolden(t, []string{"gate", "check", "--json", req}, 0, gatePassJSON)
}

const (
	gatePolicy  = "678f7ab306d78bc587d4c3a29cd24c1ccccbd62224b80407c3c47be8b7d824d4"
	gateSubject = "490195b4ef2086598967073922e0e6d140894a52cdb8859787ccf708f580c9a0"
	gateRest    = "gate g-impl - not-evaluated 0/0\ngate g-review - not-evaluated 0/0\ngate g-final - not-evaluated 0/0\n"

	gateBlockedText = "aip gate check: blocked\nphase: design\nchange: chg-0001\npolicy: " + gatePolicy + "\n" + gateLayer + "risk: medium\n" +
		"gate g-design human blocked 0/1 GATE-APPROVALS-MISSING\n" + gateRest +
		"finding GATE-APPROVALS-MISSING gate=g-design stage=design\n" + gTrailer
	gatePassText = "aip gate check: pass\nphase: design\nchange: chg-0001\npolicy: " + gatePolicy + "\n" + gateLayer + "risk: medium\n" +
		"gate g-design human passed 1/1\n" + gateRest + gTrailer
	gateLayer = "layer acme 1 " + gatePolicy + "\n"
	gTrailer  = "coverage: g1-candidate\ninputs: supplied\nauthority: a local pass is never authority; a signature proves possession of a key, not who typed\n"

	gateDataHead = `"phase":"design","coverage":"g1-candidate","inputs":"supplied","changeId":"chg-0001","policyDigest":"` + gatePolicy +
		`","policyLayers":[{"policyId":"acme","revision":1,"sha256":"` + gatePolicy + `"}],"risk":{"tier":"medium","policyChange":false,"paths":[]},"gates":[`
	gateDataRest = `{"gateId":"g-impl","stage":"implementation","status":"not-evaluated","approvals":0,"required":0,"codes":[]},` +
		`{"gateId":"g-review","stage":"review","status":"not-evaluated","approvals":0,"required":0,"codes":[]},` +
		`{"gateId":"g-final","status":"not-evaluated","approvals":0,"required":0,"codes":[]}],`
	gateBlockedJSON = `{"cliContract":"ic02-cli-4","command":"gate check","ok":false,"data":{"result":"blocked",` + gateDataHead +
		`{"gateId":"g-design","stage":"design","mode":"human","status":"blocked","approvals":0,"required":1,"codes":["GATE-APPROVALS-MISSING"]},` +
		gateDataRest + `"codes":["GATE-APPROVALS-MISSING"],"findings":[{"code":"GATE-APPROVALS-MISSING","gateId":"g-design","stage":"design"}],"notices":[]},` +
		`"error":` + gRejectedErr + "}\n"
	gatePassJSON = `{"cliContract":"ic02-cli-4","command":"gate check","ok":true,"data":{"result":"pass",` + gateDataHead +
		`{"gateId":"g-design","stage":"design","mode":"human","status":"passed","approvals":1,"required":1,"codes":[]},` +
		gateDataRest + `"codes":[],"findings":[],"notices":[]},"error":null}` + "\n"
	gateApprovalDoc = `{"schemaVersion":"g1-approval-1","changeId":"chg-0001","gateId":"g-design","decision":"approve","subjectDigest":"` + gateSubject +
		`","policyDigest":"` + gatePolicy + `","approverId":"ayse","keyId":"k1","issuedAt":"2026-12-09T11:00:00Z","expiresAt":"2026-12-16T11:00:00Z",` +
		`"reason":"Reviewed against the agreed scope",` +
		`"signature":"Kv1EDvD1UNMYu0eDGK7H2Q8SweIy4fygJe9e9ReOnR8Oa9xlcCzxbx8ZdmUiWBQzVmb3bolBsylgOpiQ2XaCCA=="}` + "\n"
)

// Exit 1: loader failures inside internal/g1 and results breaking their invariants.
func TestGateInternalError(t *testing.T) {
	d := defaultDeps()
	d.gateCheck = func(*deps, string) (govern.Result, error) { return govern.Result{}, errors.New("injected") }
	d.gateSubject = func(*deps, string) (g1.SubjectReport, error) { return g1.SubjectReport{}, errors.New("injected") }
	d.approvalSign = func(*deps, string) (*g1.Approval, []govern.Finding, error) { return nil, nil, errors.New("injected") }
	d.gateStatus = func(*deps, string) (g1.StatusReport, error) { return g1.StatusReport{}, errors.New("injected") }
	d.gateEvent = func(*deps, string) (*g1.EventDoc, []govern.Finding, error) { return nil, nil, errors.New("injected") }
	all := [][]string{{"gate", "check", "x.json"}, {"gate", "subject", "x.json"}, {"gate", "status", "x.json"}, {"gate", "event", "x.json"}, {"approval", "sign", "x.json"}}
	for _, args := range all {
		runGoldenWith(t, d, args, 1, gInternalText)
		runGoldenWith(t, d, append([]string{"--json"}, args...), 1, gEnv("null", "null", gInternalErr))
	}
	d.gateCheck = func(*deps, string) (govern.Result, error) { return govern.Result{Result: "pass"}, nil }
	d.gateSubject = func(*deps, string) (g1.SubjectReport, error) { return g1.SubjectReport{}, nil }
	d.approvalSign = func(*deps, string) (*g1.Approval, []govern.Finding, error) { return nil, nil, nil }
	d.gateStatus = func(*deps, string) (g1.StatusReport, error) { return g1.StatusReport{Valid: true}, nil }
	d.gateEvent = func(*deps, string) (*g1.EventDoc, []govern.Finding, error) { return nil, nil, nil }
	for _, args := range all {
		runGoldenWith(t, d, args, 1, gInternalText)
	}
}

func TestTextSafe(t *testing.T) {
	for in, want := range map[string]string{"src/a.go": "src/a.go", "a b": `"a b"`, "a\nfinding X": `"a\nfinding X"`, "": `""`} {
		if got := textSafe(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// R3: the brief rows of `gate subject` quote every input value, so a decision text cannot forge a row.
func TestGateSubjectBriefText(t *testing.T) {
	tr := g1test.New(t)
	forged := "brief gate g-final human 9/9"
	tr.Change["decisions"] = []any{map[string]any{"id": "d1", "kind": "assumption", "stage": "design",
		"text": "fine\n" + forged, "status": "open"}}
	req := tr.Write()
	code, out, _ := runCLI(t, "gate", "subject", req)
	if code != 0 || !strings.HasPrefix(out, "aip gate subject: complete\n") {
		t.Fatalf("subject: %d %q", code, out)
	}
	for _, line := range strings.Split(out, "\n") {
		if line == forged {
			t.Fatalf("decision text forged a row:\n%s", out)
		}
	}
	for _, want := range []string{
		"\nlayer acme 1 ",
		"\nbrief risk medium\n",
		"\nbrief path change-record .ai/changes/chg-0001/change.json\n",
		"\nbrief stage design persona=architect producer=agent:session-1 tool=claude-code deliverable=design.md sha256=",
		"\nbrief source design arch-std v1\n",
		"\nbrief decision d1 kind=assumption stage=design status=open text=" + strconv.Quote("fine\n"+forged) + "\n",
		"\nbrief check unit-tests passed implementation\n",
		"\nbrief gate g-final human 0/1\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	_, out, _ = runCLI(t, "--json", "gate", "subject", req)
	var rep subjectData
	if json.Unmarshal(envelopeOf(t, out).Data, &rep) != nil || rep.Brief == nil || rep.Brief.Decisions[0].Text != "fine\n"+forged ||
		len(rep.PolicyLayers) != 1 {
		t.Fatalf("json brief: %s", out)
	}
}
