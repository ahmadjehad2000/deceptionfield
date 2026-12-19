//go:build !windows

package winsvc

import (
	"context"
	"errors"
	"testing"
)

func TestUnsupportedOffWindows(t *testing.T) {
	for name, err := range map[string]error{
		"Install":   Install("/usr/bin/agent", ""),
		"Uninstall": Uninstall(),
		"Start":     Start(),
		"Stop":      Stop(),
		"Dispatch":  Dispatch(func(context.Context) error { return nil }),
	} {
		if !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
