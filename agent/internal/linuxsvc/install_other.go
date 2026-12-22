//go:build !linux

package linuxsvc

import (
	"errors"
	"io"
)

// ErrUnsupported is for a host without systemd.
var ErrUnsupported = errors.New("systemd is Linux only")

// Install is Linux only.
func Install(Options, io.Writer) error { return ErrUnsupported }

// Existing is Linux only.
func Existing(string) (string, bool) { return "", false }

// Uninstall is Linux only.
func Uninstall(string) error { return ErrUnsupported }

// Start is Linux only.
func Start(string) error { return ErrUnsupported }

// Stop is Linux only.
func Stop(string) error { return ErrUnsupported }

// Limits is Linux only.
func Limits() bool { return false }
