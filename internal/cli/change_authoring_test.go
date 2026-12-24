//go:build !aip_verifier_only

package cli

// Tests of the change commands that write the record, a lock or an approval file. The verifier-only build
// refuses every such write (CHG-AUTHORING-DISABLED), so these run only in the default and pilot builds;
// change_verifier_test.go proves the refusal.

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/barisakdas/aip/internal/g1"
	"github.com/barisakdas/aip/internal/g1/g1test"
)

func TestChangeWritesAndDryRun(t *testing.T) {
	tr, common := changeTree(t)
	claim := append([]string{"change", "claim", "--stage", "design", "--actor", "agent:session-1:claude-code", "--at", "2026-12-09T09:00:00Z"}, common...)
	before := changeFile(t, tr)
	code, out, errOut := runCLI(t, append(claim, "--dry-run")...)
	if code != 0 || errOut != "" || !strings.HasPrefix(out, "aip change claim: dry-run\nwould write .ai/changes/chg-0001/change.json (event 1 claim design)\n{\n") {
		t.Fatalf("dry-run: %d %q", code, out)
	}
	if !bytes.Equal(before, changeFile(t, tr)) {
		t.Fatal("--dry-run wrote the record")
	}
	code, out, _ = runCLI(t, append([]string{"--json"}, claim...)...)
	var e struct {
		Command string     `json:"command"`
		OK      bool       `json:"ok"`
		Data    changeData `json:"data"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &e) != nil || e.Command != "change claim" || !e.OK || !e.Data.Written ||
		len(e.Data.Writes) != 1 || e.Data.Writes[0].Content != nil || e.Data.Event == nil || e.Data.Event.Seq != 1 {
		t.Fatalf("json: %d %s", code, out)
	}
	if bytes.Equal(before, changeFile(t, tr)) {
		t.Fatal("the claim was not written")
	}
	// The same event again is refused (exit 4, nothing written).
	after := changeFile(t, tr)
	code, out, _ = runCLI(t, claim...)
	if code != 4 || out != "aip change claim: refused\nfinding LIF-EVENT-INVALID ref=2 detail=state:claimed\n"+
		"hint: ref=2 is the position of the offending event in the record's event log (1 = the first event; a refused new event has the position after the last one); detail names the rule it breaks\nwritten: false\n" ||
		!bytes.Equal(after, changeFile(t, tr)) {
		t.Fatalf("repeated claim: %d %q", code, out)
	}
	// Bad values are refusals with the flag named, never echoed.
	code, out, _ = runCLI(t, append([]string{"change", "claim", "--stage", "design", "--actor", "robot:\x01", "--at", "2026-12-09T09:00:00Z"}, common...)...)
	if code != 4 || out != "aip change claim: refused\nfinding CHG-ARG-INVALID path=--actor\nwritten: false\n" {
		t.Fatalf("bad actor: %d %q", code, out)
	}
	code, out, _ = runCLI(t, append([]string{"change", "claim", "--stage", "design", "--actor", "agent:a", "--at", "\xff"}, common...)...)
	if code != 4 || !strings.Contains(out, "finding CHG-ARG-INVALID path=--at\n") {
		t.Fatalf("non-UTF-8 value: %d %q", code, out)
	}
}

// Without --at the event time is the clock (UTC, whole seconds).
func TestChangeClockDefault(t *testing.T) {
	tr, common := changeTree(t)
	d := defaultDeps()
	d.clock = func() time.Time { return time.Date(2026, 12, 9, 10, 11, 12, 999, time.FixedZone("x", 3600)) }
	var out, errOut bytes.Buffer
	code := d.run(append([]string{"change", "claim", "--stage", "design", "--actor", "agent:session-1"}, common...), &out, &errOut)
	if code != 0 || !bytes.Contains(changeFile(t, tr), []byte(`"at": "2026-12-09T09:11:12Z"`)) {
		t.Fatalf("%d %s %s", code, out.String(), changeFile(t, tr))
	}
}

type failingWFS struct {
	g1.OSFS
	err error
}

func (f failingWFS) ReplaceBeneath(dir, rel string, old []byte, existed bool, data []byte) error {
	return f.err
}

func TestChangeWriteFailures(t *testing.T) {
	for _, c := range []struct {
		err  error
		code string
	}{{g1.ErrConcurrent, "CHG-CONCURRENT-MODIFICATION"}, {g1.ErrNotRegular, "CHG-PATH-UNSAFE"}, {errors.New("disk full"), "CHG-WRITE-FAILED"}} {
		tr, common := changeTree(t)
		before := changeFile(t, tr)
		d := defaultDeps()
		d.wfs = failingWFS{err: c.err}
		var out, errOut bytes.Buffer
		code := d.run(append([]string{"change", "claim", "--stage", "design", "--actor", "agent:a", "--at", "2026-12-09T09:00:00Z"}, common...), &out, &errOut)
		hint := ""
		if c.err == g1.ErrConcurrent {
			hint = "hint: the change file changed while this command ran; run the command again\n"
		}
		if code != 4 || out.String() != "aip change claim: refused\nfinding "+c.code+" ref=change\n"+hint+"written: false\n" || !bytes.Equal(before, changeFile(t, tr)) {
			t.Fatalf("%v: %d %q", c.err, code, out.String())
		}
	}
}

func TestChangeApproveOutput(t *testing.T) {
	tr := g1test.New(t)
	tr.Write()
	common := []string{"--repo", tr.Path("head"), "--change", g1test.ChangeID, "--policy", tr.Path("head/" + g1test.PolicyRel),
		"--policy-path", g1test.PolicyRel, "--at", "2026-12-09T11:00:00Z"}
	key := tr.Path(tr.KeyFile("ayse"))
	args := append([]string{"change", "approve", "--gate", "g-design", "--approver", "ayse", "--key", key, "--reason", "Design matches"}, common...)
	code, out, errOut := runCLI(t, args...)
	if code != 0 || errOut != "" || !strings.HasPrefix(out, "aip change approve: written\ngate g-design ") || !strings.Contains(out, "\nbrief gate g-design human 0/1\n") ||
		!strings.Contains(out, "\nwrote .ai/changes/chg-0001/approvals/g-design-ayse.json (approve of g-design by ayse)\n") || !strings.HasSuffix(out, g1Trailer) {
		t.Fatalf("approve: %d\n%s", code, out)
	}
	pemBytes, _ := os.ReadFile(key)
	for _, b := range [][]byte{[]byte(out), changeFileApproval(t, tr)} {
		if bytes.Contains(b, []byte("PRIVATE")) || bytes.Contains(b, pemBytes[30:60]) {
			t.Fatal("key material in the output or the approval file")
		}
	}
	// The key inside the repository is refused before it is read; nothing is written.
	inside := tr.Path("head/me.pem")
	os.WriteFile(inside, pemBytes, 0o600)
	args[7] = inside
	code, out, _ = runCLI(t, append(args, "--dry-run")...)
	if code != 4 || out != "aip change approve: refused\nfinding CHG-KEY-INSIDE-REPO ref=key\nwritten: false\n" {
		t.Fatalf("key inside the repository: %d %q", code, out)
	}
}

func changeFileApproval(t *testing.T, tr *g1test.Tree) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(tr.ChangeDir(), "approvals", "g-design-ayse.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
