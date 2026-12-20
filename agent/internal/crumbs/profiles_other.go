//go:build !linux && !darwin && !windows

package crumbs

// Profiles finds no users on this OS.
func Profiles() []Profile { return nil }
