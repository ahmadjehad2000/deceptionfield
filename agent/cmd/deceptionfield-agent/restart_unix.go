//go:build !windows

package main

import (
	"fmt"
	"os"
	"syscall"

	"github.com/deceptionfield/deceptionfield/agent/internal/agent"
)

// restart replaces this process with the binary now at the path this process
// started from, after an automatic update or a rollback, keeping its
// arguments, environment and PID (so systemd and launchd see the same
// service). The path is the one taken at start: once the running binary has
// been renamed to .previous, os.Executable names that file instead.
func restart() error {
	exe, err := agent.StartPath()
	if err != nil {
		return fmt.Errorf("run: restart after update: %w", err)
	}
	if err := syscall.Exec(exe, os.Args, os.Environ()); err != nil { // #nosec G204 G702 -- this agent's own binary, restarting itself
		return fmt.Errorf("run: restart after update: %w", err)
	}
	return nil
}
