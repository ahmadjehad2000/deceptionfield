//go:build !linux && !darwin && !windows

package listener

func askWhere(uintptr) {}

func askedOf([]byte) asked { return asked{} }

func sourceControl(asked) []byte { return nil }
