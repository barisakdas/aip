//go:build !windows && !unix

package vendormanifest

import (
	"errors"
	"testing"
)

// linkCount fails closed where the platform gives no hard-link count.
func linkCount(path string) (uint64, error) {
	return 0, errors.New(path + ": hard-link count is not available on this platform")
}

func dirLink(t *testing.T, link, target string) {
	t.Helper()
	t.Skip("no directory link support on this platform")
}
