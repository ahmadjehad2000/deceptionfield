package agent

import (
	"runtime"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// Version is reported to the manager. The command sets it from its own
// build-time version before enrolling or running.
var Version = "dev"

// maxVersion is the manager's Short limit (contracts.py).
const maxVersion = 120

// Capabilities are what this agent serves on every OS: the listener
// protocols, and file-decoy (place, drift check, restore).
var Capabilities = []string{"http", "tcp-banner", "file-decoy"}

// readCapability is added to the report while the open watcher of this OS is
// watching.
var readCapability = map[string]string{"linux": "file-read-linux", "windows": "file-read-windows"}

// Info describes this agent in the shape the manager's AgentInfo expects.
func Info() wire.AgentInfo {
	v := Version
	if v == "" {
		v = "dev"
	}
	if len(v) > maxVersion {
		v = v[:maxVersion]
	}
	return wire.AgentInfo{
		Version:      v,
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		Mode:         "network",
		Capabilities: append([]string(nil), Capabilities...),
	}
}
