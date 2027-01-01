//go:build !linux

package filedecoy

// Stuck is about the openings Linux holds.
func Stuck() bool { return false }
