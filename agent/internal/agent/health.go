package agent

import (
	"net"
	"runtime"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// maxAddresses is the manager's limit on reported addresses (wire.py Health).
const maxAddresses = 16

// health is the agent's own state for the sync report: uptime, memory, the
// state directory's free space, its clock and its addresses. capture, when
// set, adds the packet capture's state.
func health(dir string, started time.Time, capture func() *wire.CaptureHealth) *wire.Health {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	h := &wire.Health{
		UptimeS:     int64(time.Since(started).Seconds()),
		MemoryBytes: mem.Sys,
		Goroutines:  runtime.NumGoroutine(),
		Clock:       time.Now().UTC().Format(time.RFC3339),
		Addresses:   addresses(),
	}
	if free, ok := diskFree(dir); ok {
		h.DiskFreeBytes = &free
	}
	if capture != nil {
		h.Capture = capture()
	}
	return h
}

// addresses are the host's global unicast addresses: what the manager maps an
// internal source address to this agent's host by.
func addresses() []string {
	found, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range found {
		ipnet, ok := a.(*net.IPNet)
		if !ok || !ipnet.IP.IsGlobalUnicast() {
			continue
		}
		out = append(out, ipnet.IP.String())
		if len(out) == maxAddresses {
			break
		}
	}
	return out
}
