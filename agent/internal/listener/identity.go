package listener

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// IdentitiesCapability says the agent takes a manifest's identities, its
// per_address and a listener's listen_on.
const IdentitiesCapability = "identities"

// SystemsCapability says it takes the system of an identity too.
const SystemsCapability = "identity-os"

// identities are the servers one agent pretends to be. Without any, every
// decoy of the agent says it is the engine's persona. An identity is a
// persona of its own for the addresses and listeners it names; perAddress
// makes every other address one too.
type identities struct {
	mu         sync.Mutex
	base       *Persona
	list       []identity
	perAddress bool
	made       map[string]*Persona // by what they were made from; kept across plans
}

type identity struct {
	wire.Identity
	persona *Persona
}

// set takes the plan's identities. Two that would say the same host name get
// one of their own: names are few, and two servers of one name are none.
func (s *identities) set(base *Persona, m *wire.Manifest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.base != base {
		s.base, s.made = base, nil
	}
	s.list, s.perAddress = nil, false
	if m == nil {
		return
	}
	s.perAddress = m.PerAddress
	windows, linux := map[string]bool{}, map[string]bool{}
	for _, row := range m.Identities {
		windows[netbios(row.WindowsName)] = row.WindowsName != ""
		linux[row.LinuxName] = row.LinuxName != ""
	}
	for _, row := range m.Identities {
		p := s.make("identity/"+row.ID, row.Domain, row.OS)
		host, name := p.Host, p.Linux
		for n := 1; windows[host]; n++ {
			host = numbered(p.Host, n)
		}
		for n := 1; linux[name]; n++ {
			name = numbered(p.Linux, n)
		}
		if row.WindowsName != "" {
			host = netbios(row.WindowsName)
		}
		if row.LinuxName != "" {
			name = row.LinuxName
		}
		if p.windows() && row.LinuxName == "" {
			name = strings.ToLower(host)
		}
		windows[host], linux[name] = true, true
		s.list = append(s.list, identity{row, p.named(host, name)})
	}
}

// make draws the persona of one use; the same for as long as the engine's own
// stays, so nothing it claims (its last sign-in, its uptime) moves.
func (s *identities) make(use, domain, os string) *Persona {
	if domain == "" {
		domain = s.base.Domain
	}
	key := use + "|" + domain + "|" + os
	if p := s.made[key]; p != nil {
		return p
	}
	p := newPersonaOf(SeedFrom(fmt.Sprintf("%d/%s", s.base.Seed, use)), domain, os, time.Now())
	p.own = true
	if s.made == nil || len(s.made) >= keepMax {
		s.made = map[string]*Persona{}
	}
	s.made[key] = p
	return p
}

// named is p under other host names.
func (p *Persona) named(windows, linux string) *Persona {
	if windows == p.Host && linux == p.Linux {
		return p
	}
	c := *p
	c.Host, c.Linux, c.DockerName = windows, linux, linux
	c.Motd = c.motdFor(linux)
	return &c
}

// numbered is a host name with another number at its end.
func numbered(name string, n int) string {
	return fmt.Sprintf("%s%02d", strings.TrimRight(name, "0123456789"), n)
}

// of is who a listener says it is at an address: the identity that names both,
// else the one that names the address, else the one that names the listener,
// else the address's own when every address is a server, else the engine's
// persona. Loopback is the host itself.
func (s *identities) of(listener string, at netip.Addr) *Persona {
	s.mu.Lock()
	defer s.mu.Unlock()
	var found *Persona
	best := 0
	for _, id := range s.list {
		score := 0
		if len(id.Addresses) > 0 {
			if !at.IsValid() || !slices.Contains(id.Addresses, at.String()) {
				continue
			}
			score += 2
		}
		if len(id.Listeners) > 0 {
			if !slices.Contains(id.Listeners, listener) {
				continue
			}
			score++
		}
		if score > best {
			best, found = score, id.persona
		}
	}
	if found != nil {
		return found
	}
	if s.perAddress && at.IsValid() && !at.IsLoopback() && !at.IsUnspecified() {
		return s.address(at)
	}
	return s.base
}

// address is the persona of an address of its own. Its host names carry the
// address's last number, as many networks name their servers, so no two of a
// subnet are alike.
func (s *identities) address(at netip.Addr) *Persona {
	p := s.make("address/"+at.String(), "", "")
	raw := at.AsSlice()
	last := int(raw[len(raw)-1])
	return p.named(numbered(p.Host, last), numbered(p.Linux, last))
}

// addrOf is the address of a socket's end, without a zone, IPv4 as IPv4.
func addrOf(a net.Addr) netip.Addr {
	var ip net.IP
	switch t := a.(type) {
	case *net.TCPAddr:
		ip = t.IP
	case *net.UDPAddr:
		ip = t.IP
	}
	at, _ := netip.AddrFromSlice(ip)
	return at.Unmap()
}

// whoAt is who a listener of the engine says it is to a connection that
// reached it at local.
func (e *Engine) whoAt(listener string, local net.Addr) *Persona {
	base := e.who()
	e.names.mu.Lock()
	current := e.names.base == base
	e.names.mu.Unlock()
	if !current { // The persona changed since the plan was applied, or none was.
		e.names.set(base, e.planned.Load())
	}
	return e.names.of(listener, addrOf(local))
}

// Identities is what the agent reports: who each identity of the plan and,
// when every address is a server, each address of the host says it is.
func (e *Engine) Identities() []wire.IdentityState {
	e.whoAt("", nil) // Up to date with the persona.
	s := &e.names
	s.mu.Lock()
	defer s.mu.Unlock()
	row := func(id, address string, p *Persona) wire.IdentityState {
		return wire.IdentityState{ID: id, Address: address, OS: p.OS, Domain: p.Domain, Host: p.Host, LinuxHost: p.Linux}
	}
	var out []wire.IdentityState
	for _, id := range s.list {
		out = append(out, row(id.ID, "", id.persona))
	}
	if s.perAddress {
		for _, at := range ownAddresses() {
			if len(out) < identityStates && !slices.ContainsFunc(s.list, func(id identity) bool {
				return len(id.Listeners) == 0 && slices.Contains(id.Addresses, at.String())
			}) {
				out = append(out, row("", at.String(), s.address(at)))
			}
		}
	}
	return out
}

// identityStates bounds the report (wire.Report.identities in the manager).
const identityStates = 64

// ownAddresses are the host's own addresses, other than loopback and
// link-local ones, in order.
var ownAddresses = OwnAddresses

// KnowAddresses tells a process that cannot ask the system for them which
// addresses the host has.
func KnowAddresses(list func() []netip.Addr) { ownAddresses = list }

// OwnAddresses asks the system for them.
func OwnAddresses() []netip.Addr {
	found, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range found {
		if n, ok := a.(*net.IPNet); ok {
			if at, ok := netip.AddrFromSlice(n.IP); ok && !at.IsLoopback() && !at.IsLinkLocalUnicast() {
				out = append(out, at.Unmap())
			}
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

// warm makes the keys a MySQL or SSH decoy will be asked for, one persona after
// another: an RSA key takes long enough that the first answer would be late.
func (e *Engine) warm(l wire.Listener) {
	people := []*Persona{e.whoAt(l.ID, nil)}
	e.names.mu.Lock()
	for _, id := range e.names.list {
		if len(id.Listeners) == 0 || slices.Contains(id.Listeners, l.ID) {
			people = append(people, id.persona)
		}
	}
	each := e.names.perAddress
	e.names.mu.Unlock()
	if each {
		for _, at := range ownAddresses() {
			people = append(people, e.names.of(l.ID, at))
		}
	}
	done := map[uint64]bool{}
	for _, p := range people {
		if !done[p.Seed] {
			done[p.Seed] = true
			if l.Protocol == "ssh" {
				warmSSH(p)
			} else {
				warmMySQL(l.Banner, p)
			}
		}
	}
}

// mayListen says whether the agent may listen on address: any when it was
// told to listen on all of that family, else only the one it was given
// (enroll --bind). A plan never widens that.
func mayListen(bind string, address netip.Addr) bool {
	b, err := netip.ParseAddr(bind)
	if err != nil {
		return false
	}
	return b.Unmap() == address || b == netip.IPv6Unspecified() || b == netip.IPv4Unspecified() && address.Is4()
}
