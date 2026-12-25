package listener

import (
	"net"
	"sync"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// Listeners the host serves rather than a socket (contracts.HOST_PROTOCOLS):
// decoy addresses the agent claims on its LAN, and bait names it asks the LAN
// for. Neither has a port.
const (
	DecoyHostProtocol   = "decoy-host"
	PoisonWatchProtocol = "poison-watch"
)

// hostedListener serves one host listener. apply is called with each new plan
// (the listener's addresses or names may have changed) and returns its state;
// close stops it and undoes what it did to the host, and returns when no event
// can follow.
type hostedListener interface {
	apply(p *plan) wire.State
	close()
}

// hostedKinds makes the host listener of a protocol; a protocol this OS cannot
// serve is absent (decoy-host off Linux).
var hostedKinds = map[string]func(e *Engine, id string) hostedListener{
	PoisonWatchProtocol: newPoisonWatch,
}

func isHosted(protocol string) bool {
	return protocol == DecoyHostProtocol || protocol == PoisonWatchProtocol
}

// DecoyHostV6 is the capability to claim IPv6 decoy host addresses; a
// manager sends an agent without it only the IPv4 ones.
const DecoyHostV6 = "decoy-host-v6"

// decoyHostsV6 says whether this OS's decoy hosts claim IPv6 addresses.
var decoyHostsV6 bool

// HostedProtocols are the host listeners this agent serves, as capabilities.
func HostedProtocols() []string {
	var out []string
	for _, name := range []string{DecoyHostProtocol, PoisonWatchProtocol} {
		if _, ok := hostedKinds[name]; ok {
			out = append(out, name)
		}
	}
	if _, ok := hostedKinds[DecoyHostProtocol]; ok && decoyHostsV6 {
		out = append(out, DecoyHostV6)
	}
	return out
}

type hostedEntry struct {
	protocol string
	l        hostedListener
}

// reconcileHosted serves the host listener id with p, starting it if needed.
// Called with e.mu held.
func (e *Engine) reconcileHosted(id string, p *plan) wire.State {
	build, ok := hostedKinds[p.listener.Protocol]
	if !ok {
		return wire.State{Reason: reasonUnsupported}
	}
	entry := e.hosted[id]
	if entry == nil {
		entry = &hostedEntry{protocol: p.listener.Protocol, l: build(e, id)}
		e.hosted[id] = entry
	}
	return entry.l.apply(p)
}

// stopHosted closes the host listener id. Called with e.mu held.
func (e *Engine) stopHosted(id string) {
	if entry := e.hosted[id]; entry != nil {
		entry.l.close()
		delete(e.hosted, id)
	}
	e.reachedMu.Lock()
	delete(e.reached, id)
	e.reachedMu.Unlock()
}

// touch records that host listener id saw something now.
func (e *Engine) touch(id string) {
	e.reachedMu.Lock()
	e.reached[id] = time.Now().UTC()
	e.reachedMu.Unlock()
}

// decoyAddresses is the set of decoy host addresses the agent holds now: a
// connection to one of them names it in its detail (Detail.local), so the
// manager knows a decoy host was reached.
type decoyAddresses struct {
	mu      sync.RWMutex
	set     map[string]map[string]bool // listener id -> addresses held
	changed func()                     // told of each change (OnHeld)
}

func (d *decoyAddresses) put(id string, held map[string]bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	defer d.tell()
	if d.set == nil {
		d.set = map[string]map[string]bool{}
	}
	if len(held) == 0 {
		delete(d.set, id)
		return
	}
	d.set[id] = held
}

// tell reports the set. Called with d.mu held.
func (d *decoyAddresses) tell() {
	if d.changed != nil {
		d.changed()
	}
}

// local is the address a connection reached, when it is a decoy host's.
func (d *decoyAddresses) local(a net.Addr) string {
	var ip string
	switch t := a.(type) {
	case *net.TCPAddr:
		ip = ipString(t.IP)
	case *net.UDPAddr:
		ip = ipString(t.IP)
	default:
		return ""
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	for _, held := range d.set {
		if held[ip] {
			return ip
		}
	}
	return ""
}
