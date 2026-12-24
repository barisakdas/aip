//go:build unix

package cli

import (
	"io/fs"
	"os"
	"syscall"
)

// openNonblock keeps an open of a path swapped to a FIFO from blocking; reads of regular files
// and directories are unaffected.
const openNonblock = syscall.O_NONBLOCK

// linkCount returns the hard-link count of an open regular file from its stat result.
func linkCount(_ *os.File, info fs.FileInfo) (uint64, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Nlink), true
}
