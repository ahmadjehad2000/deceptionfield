//go:build !windows

package state

import "os"

// protectDir makes dir owner-only (0700); with create, a missing dir is
// created. Without create there is nothing to check: the files themselves are
// written 0600.
func protectDir(dir string, create bool) error {
	if !create {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700) // #nosec G302 -- a directory needs the search bit
	return nil
}
