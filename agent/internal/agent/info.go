package agent

import (
	"os"
	"runtime"

	"github.com/deceptionfield/deceptionfield/agent/internal/crumbs"
	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// Version is reported to the manager. The command sets it from its own
// build-time version before enrolling or running.
var Version = "dev"

// maxVersion is the manager's Short limit (contracts.py).
const maxVersion = 120

// Capabilities are what this agent serves on every OS: the listener
// protocols, file-decoy (place, drift check, restore) and the protocol
// decoys (listener.Protocols), and the host listeners it can serve here
// (listener.HostedProtocols: the poison watch, and decoy hosts on Linux as
// root).
var Capabilities = append(append([]string{"http", listener.HTTPSProtocol, "tcp-banner", "file-decoy", "tarpit", listener.TrailCapability, listener.IdentitiesCapability, listener.SystemsCapability}, listener.Protocols()...),
	listener.HostedProtocols()...)

// privilegedPorts is the capability to bind a port below 1024: root on Linux;
// any process on Windows and macOS.
const privilegedPorts = "privileged-ports"

func canBindPrivileged() bool {
	return runtime.GOOS != "linux" || os.Geteuid() == 0
}

// updateAgain is the capability to try a version again that was put back here:
// after a day, or when the offer says that an admin asked (update.Refused).
const updateAgain = "update-again"

// readCapability is added to the report while the open watcher of this OS is
// watching.
var readCapability = map[string]string{"linux": "file-read-linux", "windows": "file-read-windows", "darwin": "file-read-macos"}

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
		Capabilities: capabilities(),
	}
}

func capabilities() []string {
	out := append(append([]string(nil), Capabilities...), updateAgain)
	if crumbs.CanEdit() {
		out = append(out, crumbs.Capability, crumbs.AccountsCapability)
		if crumbs.SystemRegistry() != nil {
			out = append(out, crumbs.RegistryCapability)
		}
	}
	if canBindPrivileged() {
		out = append(out, privilegedPorts)
	}
	return out
}
