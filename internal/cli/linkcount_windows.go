//go:build windows

package cli

import (
	"io/fs"
	"os"
	"syscall"
)

// openNonblock is 0: a Windows open of a regular-file path cannot block on a FIFO.
const openNonblock = 0

// linkCount returns the hard-link count of an open regular file, read from its handle with
// GetFileInformationByHandle (the same source as the vendor link checks).
func linkCount(f *os.File, _ fs.FileInfo) (uint64, bool) {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return 0, false
	}
	return uint64(info.NumberOfLinks), true
}
