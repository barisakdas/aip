package cli

// Concurrent change writers (G1 §9.1): every writing command holds the change directory's lock file
// from its read to its rename, so no success report is ever lost. Writers run as goroutines and as
// separate processes (this test binary re-executed), against one change record.

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/barisakdas/aip/internal/g1"
)

// TestChangeLockHelperProcess is not a test: re-executed with AIP_TEST_CHANGE_CHILD=1 it runs the
// CLI on the arguments after "--" and exits with its status.
func TestChangeLockHelperProcess(t *testing.T) {
	if os.Getenv("AIP_TEST_CHANGE_CHILD") != "1" {
		return
	}
	args := os.Args
	for i, a := range args {
		if a == "--" {
			args = args[i+1:]
			break
		}
	}
	if len(args) == 2 && args[0] == "hold-lock" {
		unlock, err := (g1.OSFS{}).LockBeneath(args[1], g1.LockFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("locked")
		// Wait for the parent to terminate this process without closing the lock.
		time.Sleep(time.Minute)
		unlock()
		os.Exit(2)
	}
	os.Exit(Run(args, os.Stdout, os.Stderr))
}

func TestChangeLockReleasedOnProcessExit(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestChangeLockHelperProcess$", "--", "hold-lock", dir)
	child.Env = append(os.Environ(), "AIP_TEST_CHANGE_CHILD=1")
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if child.ProcessState == nil {
			child.Process.Kill()
			child.Wait()
		}
	})
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "locked" {
		t.Fatalf("child did not take lock: %q: %v", line, err)
	}
	if unlock, err := (g1.OSFS{}).LockBeneath(dir, g1.LockFile); err == nil {
		unlock()
		t.Fatal("parent acquired a live child's lock")
	} else if err != g1.ErrLocked {
		t.Fatal(err)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err == nil {
		t.Fatal("expected a terminated child")
	}
	unlock, err := (g1.OSFS{}).LockBeneath(dir, g1.LockFile)
	if err != nil {
		t.Fatal("process exit did not release lock", err)
	}
	unlock()
}
