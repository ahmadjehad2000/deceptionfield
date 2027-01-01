//go:build !linux

package apart

import "errors"

// keepIn exists on Linux only.
func keepIn() error { return errors.New("only Linux can forbid it") }
