//go:build !unix && !windows

package cli

import (
	"io/fs"
	"os"
)

// openNonblock is 0 where no non-blocking open flag exists.
const openNonblock = 0

// linkCount has no hard-link source on this platform; every file counts as singly linked.
func linkCount(*os.File, fs.FileInfo) (uint64, bool) { return 1, true }
