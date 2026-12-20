package pcap

import (
	"errors"
	"net/netip"
	"sync"
	"time"
)

// Settings are the manager's packet capture settings for this agent.
type Settings struct {
	Enabled bool
	Snaplen uint32
	RingMB  int
	Before  time.Duration
	After   time.Duration
}

// Backend is one OS's capture: it delivers each packet the filter passes, or
// (pktmon) keeps its own file and answers Snapshot.
type Backend interface {
	Name() string
	Start(ports []uint16, snaplen uint32, ringBytes int, deliver func(Packet)) error
	Stats() (packets, dropped uint64)
	Stop() error
}

// snapshotter is a backend that keeps the packets itself (pktmon's file).
type snapshotter interface {
	Snapshot() ([]Packet, error)
}

// Status is the capture's state for the agent's health block.
type Status struct {
	Backend   string
	Available bool
	Enabled   bool
	State     string // off, capturing, failed, unavailable
	Packets   uint64
	Dropped   uint64
	RingBytes uint64
	LastError string
}

// Capture runs the OS backend over the decoy ports while enabled.
type Capture struct {
	mu       sync.Mutex
	newB     func() (Backend, error)
	backend  Backend
	ring     *Ring
	settings Settings
	ports    []uint16
	state    string
	lastErr  string
	probe    func() (string, bool, error)
}

// ErrNoBackend means this OS has no capture this agent can use.
var ErrNoBackend = errors.New("pcap: no packet capture is available on this host")

// New is the capture of this OS (newBackend and probe come from the OS's file).
func New() *Capture {
	return &Capture{newB: newBackend, probe: probe, state: "off"}
}

// NewWith is a capture over a given backend, for tests.
func NewWith(b func() (Backend, error), p func() (string, bool, error)) *Capture {
	return &Capture{newB: b, probe: p, state: "off"}
}

func same(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Apply starts, restarts or stops the capture for these settings and decoy
// ports (sorted, at most MaxPorts). Errors are kept for Status.
func (c *Capture) Apply(s Settings, ports []uint16) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(ports) > MaxPorts {
		ports = ports[:MaxPorts]
	}
	want := s.Enabled && len(ports) > 0
	if c.backend != nil && (!want || !same(ports, c.ports) || s.Snaplen != c.settings.Snaplen ||
		s.RingMB != c.settings.RingMB) {
		c.backend.Stop()
		c.backend, c.ring = nil, nil
		c.state = "off"
	}
	c.settings, c.ports = s, append([]uint16(nil), ports...)
	if !want {
		c.state, c.lastErr = "off", ""
		return
	}
	if c.backend != nil {
		return
	}
	b, err := c.newB()
	if err != nil {
		c.state, c.lastErr = "unavailable", err.Error()
		return
	}
	ring := NewRing(s.RingMB << 20)
	if err := b.Start(ports, s.Snaplen, s.RingMB<<20, ring.Add); err != nil {
		c.state, c.lastErr = "failed", err.Error()
		return
	}
	c.backend, c.ring, c.state, c.lastErr = b, ring, "capturing", ""
}

// Stop ends the capture.
func (c *Capture) Stop() {
	c.Apply(Settings{}, nil)
}

// Status is the capture's state now.
func (c *Capture) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	name, available, err := c.probe()
	st := Status{Backend: name, Available: available, Enabled: c.settings.Enabled, State: c.state, LastError: c.lastErr}
	if err != nil && st.LastError == "" && c.settings.Enabled {
		st.LastError = err.Error()
	}
	if c.backend != nil {
		st.Packets, st.Dropped = c.backend.Stats()
		st.Backend = c.backend.Name()
		if c.ring != nil {
			st.RingBytes = uint64(c.ring.Bytes())
		}
	}
	return st
}

// Packets are peer's packets with a decoy port from at-Before to at+After,
// oldest first; none when the capture is off.
func (c *Capture) Packets(peer netip.Addr, port uint16, at time.Time) ([]Packet, error) {
	c.mu.Lock()
	backend, ring, s := c.backend, c.ring, c.settings
	c.mu.Unlock()
	if backend == nil {
		return nil, nil
	}
	from, to := at.Add(-s.Before), at.Add(s.After)
	if snap, ok := backend.(snapshotter); ok {
		all, err := snap.Snapshot()
		if err != nil {
			return nil, err
		}
		var out []Packet
		for _, p := range all {
			if !p.At.Before(from) && !p.At.After(to) && Matches(p, peer, port) {
				out = append(out, p)
			}
		}
		return out, nil
	}
	return ring.Slice(peer, port, from, to), nil
}

// Slice is Packets as pcapng, with how many packets it holds; nil when none.
func (c *Capture) Slice(peer netip.Addr, port uint16, at time.Time) ([]byte, int, error) {
	packets, err := c.Packets(peer, port, at)
	if err != nil || len(packets) == 0 {
		return nil, 0, err
	}
	return Write(packets, c.Snaplen()), len(packets), nil
}

// Snaplen is the snap length in force.
func (c *Capture) Snaplen() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.settings.Snaplen == 0 {
		return 65535
	}
	return c.settings.Snaplen
}

// Probe says which backend this host would use and whether it can: what
// `deceptionfield-agent capture check` prints.
func Probe() (string, bool, error) {
	return probe()
}
