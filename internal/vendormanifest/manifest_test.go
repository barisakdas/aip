// Package vendormanifest holds only tests. They enforce IC-02 revision 1 §3 and T09 from the test suite:
// vendor/ matches third_party/vendor.sha256 exactly, every vendored module is on the D03 allowlist with its
// license and notice files present, and the vendored yaml package is a byte copy of the patched source of
// truth in third_party/go-yaml-v3.
package vendormanifest

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const root = "../.."

// allowlist is the IC-02 revision 1 D03 module set with the files each module must ship in vendor/.
var allowlist = map[string][]string{
	"github.com/dlclark/regexp2 v1.12.0":              {"LICENSE"},
	"github.com/santhosh-tekuri/jsonschema/v6 v6.0.3": {"LICENSE"},
	"golang.org/x/text v0.41.0":                       {"LICENSE", "PATENTS"},
	"go.yaml.in/yaml/v3 v3.0.5":                       {"LICENSE", "NOTICE"},
}

func vendorFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	// The vendor root itself must be a plain directory: a symlink or a Windows junction (reported as irregular)
	// would let the manifest check read files from outside the source tree.
	fi, err := os.Lstat(filepath.Join(root, "vendor"))
	if err != nil {
		t.Fatal(err)
	}
	if !fi.IsDir() || fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		t.Fatalf("vendor/ must be a plain directory, not a link or junction: mode %v", fi.Mode())
	}
	err = filepath.WalkDir(filepath.Join(root, "vendor"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 || (!d.IsDir() && !d.Type().IsRegular()) {
			t.Errorf("non-regular entry under vendor/: %s", p)
			return nil
		}
		if !d.IsDir() {
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	return files
}

func sha(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestVendorManifestMatches(t *testing.T) {
	// Links are checked before anything is read through them.
	if problems := checkTrees(root); len(problems) > 0 {
		t.Fatalf("links under vendor/ or third_party/:\n%s", strings.Join(problems, "\n"))
	}
	data, err := os.ReadFile(filepath.Join(root, "third_party", "vendor.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' || bytes.ContainsRune(data, '\r') {
		t.Fatal("manifest must be non-empty LF text ending in a newline")
	}
	var listed, hashes []string
	for i, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		hash, name, ok := strings.Cut(line, "  ")
		if !ok || len(hash) != 64 || strings.ToLower(hash) != hash || !strings.HasPrefix(name, "vendor/") {
			t.Fatalf("line %d is malformed: %q", i+1, line)
		}
		if _, err := hex.DecodeString(hash); err != nil {
			t.Fatalf("line %d has a bad hash: %q", i+1, line)
		}
		if n := len(listed); n > 0 && listed[n-1] >= name {
			t.Fatalf("line %d is out of order or duplicated: %q", i+1, name)
		}
		listed = append(listed, name)
		hashes = append(hashes, hash)
	}
	if problems := checkAncestors(root, listed); len(problems) > 0 {
		t.Fatalf("links on the path to listed files:\n%s", strings.Join(problems, "\n"))
	}
	for i, name := range listed {
		if got := sha(t, name); got != hashes[i] {
			t.Errorf("%s: manifest %s, file %s", name, hashes[i], got)
		}
	}
	files := vendorFiles(t)
	if strings.Join(files, "\n") != strings.Join(listed, "\n") {
		t.Errorf("vendor/ file set differs from the manifest: %d files on disk, %d listed", len(files), len(listed))
	}
}

func TestVendoredModulesAreAllowlisted(t *testing.T) {
	f, err := os.Open(filepath.Join(root, "vendor", "modules.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "# ") {
			continue
		}
		mod := strings.TrimPrefix(line, "# ")
		if replaced, ok := strings.CutSuffix(mod, " => ./third_party/go-yaml-v3"); ok {
			mod = replaced
			if mod == "go.yaml.in/yaml/v3" { // the bare replace line repeats the replacement
				continue
			}
		}
		files, ok := allowlist[mod]
		if !ok {
			t.Errorf("vendored module outside the IC-02 allowlist: %q", mod)
			continue
		}
		seen[mod] = true
		dir := path.Join("vendor", strings.Fields(mod)[0])
		for _, name := range files {
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(path.Join(dir, name)))); err != nil {
				t.Errorf("%s: missing %s (T09)", mod, name)
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	for mod := range allowlist {
		if !seen[mod] {
			t.Errorf("allowlisted module not vendored: %s", mod)
		}
	}
}

func TestVendoredYAMLIsThePatchedCopy(t *testing.T) {
	const vendored = "vendor/go.yaml.in/yaml/v3/"
	n := 0
	for _, name := range vendorFiles(t) {
		rel, ok := strings.CutPrefix(name, vendored)
		if !ok {
			continue
		}
		n++
		if got, want := sha(t, name), sha(t, "third_party/go-yaml-v3/"+rel); got != want {
			t.Errorf("%s differs from third_party/go-yaml-v3/%s", name, rel)
		}
	}
	if n == 0 {
		t.Fatal("no vendored yaml files found")
	}
	if sha(t, vendored+"scannerc.go") != sha(t, "third_party/go-yaml-v3/scannerc.go") {
		t.Fatal("vendored scanner is not the AIP TAB patched scanner")
	}
}
