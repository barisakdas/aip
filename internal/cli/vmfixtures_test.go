package cli

// Drift guard for the VM harness inputs: the pinned SHA-256 tables duplicated in
// Invoke-AipContract.ps1 and New-TransferIso.ps1, the required-input list in
// Invoke-T05Run.ps1, and the files under scripts/cli-foundation/vm/fixtures must name
// the same files with the same bytes. smoke.py checks its inline inputs against the
// same directory, so the four sources cannot drift apart silently.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"testing"
)

var (
	pinLine     = regexp.MustCompile(`(?m)^\s*'([A-Za-z0-9._-]+)'\s*=\s*'([0-9a-f]{64})'\s*$`)
	requiredFix = regexp.MustCompile(`(?m)^\s*'fixtures/([A-Za-z0-9._-]+)',?\s*$`)
)

func vmScript(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "cli-foundation", "vm", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestVMFixturePinsMatchFiles(t *testing.T) {
	dir := filepath.Join(repoRoot, "scripts", "cli-foundation", "vm", "fixtures")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	actual := map[string]string{}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			t.Fatalf("fixtures/%s is not a regular file", e.Name())
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		actual[e.Name()] = hex.EncodeToString(sum[:])
	}
	if len(actual) == 0 {
		t.Fatal("no VM fixtures found")
	}
	for _, script := range []string{"Invoke-AipContract.ps1", "New-TransferIso.ps1"} {
		pinned := map[string]string{}
		for _, m := range pinLine.FindAllStringSubmatch(vmScript(t, script), -1) {
			if _, dup := pinned[m[1]]; dup {
				t.Errorf("%s pins %s twice", script, m[1])
			}
			pinned[m[1]] = m[2]
		}
		if !reflect.DeepEqual(pinned, actual) {
			t.Errorf("%s pin table differs from vm/fixtures:\n pinned %v\n actual %v", script, pinned, actual)
		}
	}
	var required []string
	for _, m := range requiredFix.FindAllStringSubmatch(vmScript(t, "Invoke-T05Run.ps1"), -1) {
		required = append(required, m[1])
	}
	var names []string
	for n := range actual {
		names = append(names, n)
	}
	sort.Strings(names)
	sort.Strings(required)
	if !reflect.DeepEqual(required, names) {
		t.Errorf("Invoke-T05Run.ps1 required fixtures %v, vm/fixtures has %v", required, names)
	}
}
