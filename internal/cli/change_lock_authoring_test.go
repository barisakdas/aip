//go:build !aip_verifier_only

package cli

// Concurrent writers need the write path (excluded from the verifier-only build).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/barisakdas/aip/internal/g1"
)

type writerResult struct {
	kind string // "decision" or "claim"
	code int
	out  string
}

func runWriters(t *testing.T, common []string, procs bool, n int) []writerResult {
	t.Helper()
	res := make([]writerResult, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		var args []string
		kind := "decision"
		if i%4 == 3 { // a few claims of the same stage by different actors: only one is legal
			kind = "claim"
			args = []string{"change", "claim", "--stage", "design", "--actor", fmt.Sprintf("agent:w%d", i)}
		} else {
			args = []string{"change", "decision", "add", "--kind", "assumption", "--stage", "design", "--text", fmt.Sprintf("writer %d", i),
				"--id", fmt.Sprintf("w%d", i)}
		}
		args = append(append(args, common...), "--at", "2026-12-09T09:00:00Z")
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if !procs {
				var out, errOut bytes.Buffer
				code := Run(args, &out, &errOut)
				res[i] = writerResult{kind, code, out.String() + errOut.String()}
				return
			}
			cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestChangeLockHelperProcess$", "--"}, args...)...)
			cmd.Env = append(os.Environ(), "AIP_TEST_CHANGE_CHILD=1")
			out, err := cmd.Output()
			code := 0
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else if err != nil {
				code = -1
			}
			res[i] = writerResult{kind, code, string(out)}
		}()
	}
	close(start)
	wg.Wait()
	return res
}

func TestChangeLockStress(t *testing.T) {
	for _, procs := range []bool{false, true} {
		t.Run(fmt.Sprintf("processes=%t", procs), func(t *testing.T) {
			tr, common := changeTree(t)
			res := runWriters(t, common, procs, 16)
			okDecisions, okClaims := 0, 0
			for _, r := range res {
				switch {
				case r.code == 0 && strings.Contains(r.out, "\nwrote "):
					if r.kind == "claim" {
						okClaims++
					} else {
						okDecisions++
					}
				case r.code == 4 && strings.Contains(r.out, "finding CHG-LOCKED ref=change\n"):
				case r.code == 4 && r.kind == "claim" && strings.Contains(r.out, "finding LIF-EVENT-INVALID ref=2 detail=claim-not-stale\n"):
				default:
					t.Fatalf("unexpected writer result: %d %q", r.code, r.out)
				}
			}
			var rec struct {
				Decisions []struct{ ID string } `json:"decisions"`
				Events    []struct{ Seq int }   `json:"events"`
			}
			if err := json.Unmarshal(changeFile(t, tr), &rec); err != nil {
				t.Fatalf("corrupt record: %v", err)
			}
			if len(rec.Decisions) != okDecisions || len(rec.Events) != okClaims || okClaims > 1 {
				t.Fatalf("lost update: %d decision and %d claim success reports, %d decisions and %d events stored",
					okDecisions, okClaims, len(rec.Decisions), len(rec.Events))
			}
			if okDecisions == 0 {
				t.Fatal("no writer succeeded")
			}
			// The chain replays and the record is valid.
			if code, out, _ := runCLI(t, append([]string{"change", "status", "--at", "2026-12-09T09:01:00Z"}, common...)...); code != 0 {
				t.Fatalf("status after the race: %d %s", code, out)
			}
			// The lock file must stay at a stable path. Temporary files must be removed.
			entries, _ := os.ReadDir(tr.ChangeDir())
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".") && e.Name() != g1.LockFile {
					t.Fatalf("left behind: %s", e.Name())
				}
			}
		})
	}
}

func TestChangeLockHeldEvenWithOldTimestamp(t *testing.T) {
	tr, common := changeTree(t)
	lock := filepath.Join(tr.ChangeDir(), g1.LockFile)
	if err := os.WriteFile(lock, []byte("aip-change-lock-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Minute)
	if err := os.Chtimes(lock, old, old); err != nil {
		t.Fatal(err)
	}
	unlock, err := (g1.OSFS{}).LockBeneath(tr.ChangeDir(), g1.LockFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if unlock != nil {
			unlock()
		}
	})
	before := changeFile(t, tr)
	claim := append([]string{"change", "claim", "--stage", "design", "--actor", "agent:a", "--at", "2026-12-09T09:00:00Z"}, common...)
	code, out, _ := runCLI(t, claim...)
	if code != 4 || !strings.HasPrefix(out, "aip change claim: refused\nfinding CHG-LOCKED ref=change\nhint: ") || !bytes.Equal(before, changeFile(t, tr)) {
		t.Fatalf("held lock: %d %q", code, out)
	}
	if _, err := os.Stat(lock); err != nil {
		t.Fatal("a refused writer removed another holder's lock")
	}
	if code, _, _ := runCLI(t, append(claim, "--dry-run")...); code != 0 {
		t.Fatalf("dry run must not wait for the lock: %d", code)
	}
	unlock()
	unlock = nil
	again, err := (g1.OSFS{}).LockBeneath(tr.ChangeDir(), g1.LockFile)
	if err != nil {
		t.Fatal("released lock not reacquired", err)
	}
	again()
	if _, err := os.Stat(lock); err != nil {
		t.Fatal("the stable lock file was removed", err)
	}
}
