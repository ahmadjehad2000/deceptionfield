//go:build !linux

package crumbs

// CanEdit is whether this agent may write in users' profiles.
func CanEdit() bool { return true }
