//go:build !linux

package apart

import "testing"

// Elsewhere the process itself refuses to serve with rights left (dropRights).
func checkRights(*testing.T, int) {}

const takenOver = "127.0.0.2"

func intrude() {}
