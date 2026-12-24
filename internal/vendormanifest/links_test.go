package vendormanifest

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// plainDir reports whether fi is a directory that is not a symlink or a Windows junction (reported as irregular).
func plainDir(fi fs.FileInfo) bool {
	return fi.IsDir() && fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) == 0
}

// checkTrees returns the link problems of vendor/ and third_party/ under root: each must be a plain directory, no
// entry below them may be a symlink, junction or other non-regular entry, and no file there may have a hard-link
// count above 1 (another name, possibly outside the tree, could change it after the check).
func checkTrees(root string) []string {
	var problems []string
	for _, top := range []string{"vendor", "third_party"} {
		dir := filepath.Join(root, top)
		fi, err := os.Lstat(dir)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		if !plainDir(fi) {
			problems = append(problems, fmt.Sprintf("%s/ must be a plain directory, not a link or junction: mode %v", top, fi.Mode()))
			continue
		}
		err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type()&fs.ModeSymlink != 0 || (!d.IsDir() && !d.Type().IsRegular()) {
				problems = append(problems, fmt.Sprintf("non-regular entry under %s/: %s", top, p))
				return nil
			}
			if d.IsDir() {
				return nil
			}
			n, err := linkCount(p)
			if err != nil {
				problems = append(problems, fmt.Sprintf("hard-link count of %s: %v", p, err))
			} else if n > 1 {
				problems = append(problems, fmt.Sprintf("hard-linked file under %s/ (%d links): %s", top, n, p))
			}
			return nil
		})
		if err != nil {
			problems = append(problems, err.Error())
		}
	}
	return problems
}

// checkAncestors returns a problem for every directory between root and a listed file (slash paths relative to
// root) that is a symlink or junction. Missing directories and paths with empty, "." or ".." segments are left to
// the manifest comparison.
func checkAncestors(root string, listed []string) []string {
	var problems []string
	seen := map[string]bool{}
	for _, name := range listed {
		segs := strings.Split(name, "/")
		for i := 1; i < len(segs); i++ {
			if s := segs[i-1]; s == "" || s == "." || s == ".." {
				break
			}
			dir := strings.Join(segs[:i], "/")
			if seen[dir] {
				continue
			}
			seen[dir] = true
			fi, err := os.Lstat(filepath.Join(root, filepath.FromSlash(dir)))
			if err == nil && !plainDir(fi) {
				problems = append(problems, fmt.Sprintf("link or junction on the path to %s: %s (mode %v)", name, dir, fi.Mode()))
			}
		}
	}
	return problems
}

// linkTree builds a minimal source tree in a new temporary directory and returns its root and a directory
// outside it.
func linkTree(t *testing.T) (root, outside string) {
	t.Helper()
	base := t.TempDir()
	root, outside = filepath.Join(base, "root"), filepath.Join(base, "outside")
	for name, data := range map[string]string{
		"root/vendor/modules.txt":        "# m\n",
		"root/vendor/a/b/c.go":           "package b\n",
		"root/third_party/vendor.sha256": "x  vendor/a/b/c.go\n",
		"outside/vendor.sha256":          "x  vendor/a/b/c.go\n",
		"outside/c.go":                   "package b\n",
	} {
		p := filepath.Join(base, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root, outside
}

// hardLink replaces root/rel by a hard link to a new file of equal content outside the tree.
func hardLink(t *testing.T, root, outside, rel string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	target := filepath.Join(outside, "linked-"+filepath.Base(p))
	if err := os.Rename(p, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(target, p); err != nil {
		t.Fatal(err)
	}
}

// replaceDir replaces root/rel, a directory, by a directory link to outside.
func replaceDir(t *testing.T, root, outside, rel string, link func(t *testing.T, link, target string)) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.RemoveAll(p); err != nil {
		t.Fatal(err)
	}
	link(t, p, outside)
}

// symlink makes a directory symbolic link, skipping where the account may not create one (Windows without
// Developer Mode or the privilege).
func symlink(t *testing.T, link, target string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
}

// TestLinkChecksRejectLinks covers review observations O1 (a junctioned third_party/) and O2 (a hard-linked
// vendor file): each case must be rejected by the check named, with the clean tree accepted by both.
func TestLinkChecksRejectLinks(t *testing.T) {
	listed := []string{"vendor/a/b/c.go", "vendor/modules.txt"}
	cases := []struct {
		name      string
		setup     func(t *testing.T, root, outside string)
		trees     bool // checkTrees must reject
		ancestors bool // checkAncestors must reject
	}{
		{"clean", func(*testing.T, string, string) {}, false, false},
		{"third_party junction or symlink", func(t *testing.T, root, outside string) {
			replaceDir(t, root, outside, "third_party", dirLink)
		}, true, false},
		{"third_party symlink", func(t *testing.T, root, outside string) {
			replaceDir(t, root, outside, "third_party", symlink)
		}, true, false},
		{"vendor ancestor junction or symlink", func(t *testing.T, root, outside string) {
			replaceDir(t, root, outside, "vendor/a", dirLink)
		}, true, true},
		{"vendor ancestor symlink", func(t *testing.T, root, outside string) {
			replaceDir(t, root, outside, "vendor/a/b", symlink)
		}, true, true},
		{"hard-linked vendor file", func(t *testing.T, root, outside string) {
			hardLink(t, root, outside, "vendor/a/b/c.go")
		}, true, false},
		{"hard-linked manifest", func(t *testing.T, root, outside string) {
			hardLink(t, root, outside, "third_party/vendor.sha256")
		}, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root, outside := linkTree(t)
			c.setup(t, root, outside)
			if got := checkTrees(root); (len(got) > 0) != c.trees {
				t.Errorf("checkTrees: %q, want rejection %v", got, c.trees)
			}
			if got := checkAncestors(root, listed); (len(got) > 0) != c.ancestors {
				t.Errorf("checkAncestors: %q, want rejection %v", got, c.ancestors)
			}
		})
	}
	// A listed path outside vendor/ and third_party/ is only reachable by the ancestor check.
	t.Run("listed ancestor outside the trees", func(t *testing.T) {
		root, outside := linkTree(t)
		dirLink(t, filepath.Join(root, "linked"), outside)
		if got := checkAncestors(root, []string{"linked/c.go"}); len(got) != 1 {
			t.Errorf("checkAncestors: %q, want one rejection", got)
		}
	})
}
