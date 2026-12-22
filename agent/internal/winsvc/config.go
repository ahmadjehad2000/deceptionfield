package winsvc

import (
	"errors"
	"strings"
	"time"
)

// Name is the service name; DisplayName is what services.msc shows. Rename
// changes them for a program installed under a name of its own.
var (
	Name        = "DeceptionfieldAgent"
	DisplayName = "Deception Field agent"
	Description = "Serves Deception Field decoys on this host and reports their use to the manager."
)

// Rename gives the service the program's own name, which then says nothing of
// what it is.
func Rename(name string) { Name, DisplayName, Description = name, name, name }

const (
	// LegacyTask is the scheduled task that ran the agent before the
	// service; Install removes it once the service is registered.
	LegacyTask = "Deceptionfield Agent"
	// ResetPeriod is how long without a failure resets the failure count.
	ResetPeriod = 24 * time.Hour
)

// Recovery is the restart delay after each failure: 1 minute three times,
// then every 5 minutes (the SCM repeats the last action).
var Recovery = []time.Duration{time.Minute, time.Minute, time.Minute, 5 * time.Minute}

// ImagePath is the command line the SCM runs:
//
//	"<exe>" service run [--dir "<dir>"]
//
// A double quote in either path is refused: it cannot be quoted for
// CommandLineToArgvW without ambiguity.
func ImagePath(exe, dir string) (string, error) {
	if exe == "" {
		return "", errors.New("winsvc: no executable path")
	}
	if strings.Contains(exe, `"`) || strings.Contains(dir, `"`) {
		return "", errors.New(`winsvc: a path with a double quote (") cannot be a service command line`)
	}
	cmd := quote(exe) + " service run"
	if dir != "" {
		cmd += " --dir " + quote(dir)
	}
	return cmd, nil
}

// quote wraps s in double quotes. Backslashes before a quote escape it, so a
// trailing run of them is doubled to stay literal.
func quote(s string) string {
	trimmed := strings.TrimRight(s, `\`)
	return `"` + s + strings.Repeat(`\`, len(s)-len(trimmed)) + `"`
}

// ErrNotService is returned by Dispatch when the process was not started by
// the service control manager.
var ErrNotService = errors.New("winsvc: not started by the service control manager")

// ErrUnsupported is returned off Windows, where systemd and launchd
// supervise the agent. It is declared on every OS so callers can test for it.
var ErrUnsupported = errors.New("winsvc: Windows services exist only on Windows")
