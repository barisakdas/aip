//go:build unix

package vendormanifest

import (
	"fmt"
	"os"
	"syscall"
	"testing"
)

// linkCount returns the hard-link count (st_nlink) of the file itself; a final symlink is not followed.
func linkCount(path string) (uint64, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("%s: no stat data", path)
	}
	return uint64(st.Nlink), nil
}

// dirLink makes link a symbolic link to the directory target.
func dirLink(t *testing.T, link, target string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}
