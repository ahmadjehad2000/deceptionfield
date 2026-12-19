//go:build !windows

package winsvc

import (
	"context"
)

func Install(exe, dir string) error                  { return ErrUnsupported }
func Uninstall() error                               { return ErrUnsupported }
func Start() error                                   { return ErrUnsupported }
func Stop() error                                    { return ErrUnsupported }
func Dispatch(run func(context.Context) error) error { return ErrUnsupported }
