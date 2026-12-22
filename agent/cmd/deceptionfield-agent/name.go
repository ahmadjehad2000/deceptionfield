package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/deceptionfield/deceptionfield/agent/internal/agent"
	"github.com/deceptionfield/deceptionfield/agent/internal/linuxsvc"
	"github.com/deceptionfield/deceptionfield/agent/internal/winsvc"
)

const defaultName = "deceptionfield-agent"

// name is what this program is called here, and so its service, its state
// directory and what it writes in a log: its file's own name, when someone
// gave it one (docs/agent.md, "A name of your own"). A release file's name, or
// one no service could have, is the default.
var name = defaultName

// setName takes the program's name from its path. It runs before anything
// else.
func setName() {
	exe, err := agent.StartPath()
	if err != nil {
		return
	}
	if n := nameFrom(exe); n != defaultName {
		name = n
		winsvc.Rename(n)
	}
}

func nameFrom(exe string) string {
	base := strings.TrimSuffix(filepath.Base(exe), ".exe")
	if strings.HasPrefix(base, "deceptionfield") || !linuxsvc.ValidName.MatchString(base) {
		return defaultName
	}
	return base
}

// stateDir is the default state directory of a program called n. One that
// was renamed after it enrolled keeps the directory it has.
func stateDir(n string, exists func(string) bool) string {
	own := dirOf(n)
	if n != defaultName && !exists(filepath.Join(own, "agent.json")) && exists(filepath.Join(dirOf(defaultName), "agent.json")) {
		return dirOf(defaultName)
	}
	return own
}

func dirOf(n string) string {
	switch runtime.GOOS {
	case "windows":
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		if n != defaultName {
			return filepath.Join(base, n)
		}
		return filepath.Join(base, "Deceptionfield", "Agent")
	case "darwin":
		if n != defaultName {
			return "/Library/Application Support/" + n
		}
		return "/Library/Application Support/Deceptionfield/agent"
	}
	return "/etc/" + n
}
