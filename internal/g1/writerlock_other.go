//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package g1

import (
	"errors"
	"os"
)

func tryWriterLock(*os.File) (bool, error) {
	return false, errors.New("g1: change authoring requires a supported filesystem lock")
}
