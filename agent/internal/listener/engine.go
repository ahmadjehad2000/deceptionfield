// Package listener serves a manifest's decoy listeners and reports every hit
// as a wire.Event. It mirrors the http and tcp branches of
// deceptionfield/sensor.py Engine. Clients are hostile: every connection has a
// deadline, each listener holds at most maxConns connections, and no goroutine
// outlives Close.
package listener

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

const (
	maxConns     = 256
	readTimeout  = 3 * time.Second
	writeTimeout = 10 * time.Second

	reasonBind        = "Bind or TLS setup failed"
	reasonUnsupported = "Protocol not supported by agent"
	reasonStopped     = "Agent stopped"
	reasonAddress     = "This agent may not listen"
)

// FileProtocol is the decoy-file listener's protocol. The engine skips it.
const FileProtocol = "file"

// Engine runs one socket per manifest listener.
type Engine struct {
	bind string
	sink func(wire.Event)
	open Opener

	// anyPort lets tests bind port 0. Production manifests never may: port 0
	// would bind a random port the manager does not know about.
	anyPort bool

	mu      sync.Mutex         // serialises Reconcile and Close
	servers map[string]*server // by socket.key
	closed  bool
	once    sync.Once

	reachedMu sync.Mutex
	reached   map[string]time.Time

	// headTimeout bounds reading an HTTP request head; tests may raise it.
	headTimeout time.Duration
	// streamTime bounds reading what a TCP client sends first; tests may lower it.
	streamTime time.Duration

	// detail is whether the manager takes an event's detail and a refused
	// method (SetDetail). A refused method is recorded only while it does: an
	// older manager would refuse the event.
	detail atomic.Bool
	// detailVersion is the newest detail the manager takes; research is
	// whether it told this agent to capture for research.
	detailVersion atomic.Int32
	research      atomic.Bool
	replay        atomic.Bool
	// uploads is where files written to the SMB decoy go (SetUploads).
	uploads atomic.Pointer[func(event string, files []Upload)]
	replier atomic.Pointer[replierBox] // writes decoy replies (replies.go); nil for none
	persona atomic.Pointer[Persona]    // who the decoys say they are (persona.go)
	names   identities                 // who else they say they are (identity.go)
	planned atomic.Pointer[wire.Manifest]
	tarpits atomic.Int32               // connections held by tarpit listeners (tarpit.go)
	signs   atomic.Bool                // whether the manager takes how a client greeted in TLS
	trail   atomic.Pointer[wire.Trail] // what lies in the decoys, and what opens them (trail.go)
	mazes   mazeVisitsHeld             // who goes through the maze (maze.go)
	visits  visitors                   // what each visitor changed on a decoy (visitor.go)

	// hosted are the host listeners (decoy hosts, the poison watch) by id;
	// decoys the decoy host addresses they hold now.
	hosted map[string]*hostedEntry
	decoys decoyAddresses
	// timing paces the host listeners; tests shorten it. poisonTest, set by
	// tests, adjusts each poison watch before it starts.
	timing     hostTiming
	poisonTest func(*poisonWatch)
}

// SetPersona sets who the decoys say they are. Connections already open keep
// the persona they started with; nil keeps the current one.
func (e *Engine) SetPersona(p *Persona) {
	if p != nil {
		e.persona.Store(p)
	}
}

// Persona is the persona the decoys use now.
func (e *Engine) Persona() *Persona { return e.who() }

// who is the persona of a new connection. An engine starts with one drawn
// from a random seed, so even before its first sync no two agents match.
func (e *Engine) who() *Persona {
	if p := e.persona.Load(); p != nil {
		return p
	}
	var b [8]byte
	rand.Read(b[:])
	p := NewPersona(binary.BigEndian.Uint64(b[:]), "", time.Now())
	if e.persona.CompareAndSwap(nil, p) {
		return p
	}
	return e.persona.Load()
}

// SetDetail says whether the manager takes an event's detail, as its last
// sync answer said.
func (e *Engine) SetDetail(on bool) { e.detail.Store(on) }

// SetCapture says which detail version the manager takes and whether it told
// this agent to capture for research, as its last sync answer said.
func (e *Engine) SetCapture(version int, level string) {
	e.detailVersion.Store(int32(version))
	e.research.Store(level == "research")
}

// SetSigns says whether the manager takes how an HTTPS client greeted.
func (e *Engine) SetSigns(on bool) { e.signs.Store(on) }

// SetReplay says whether the manager takes a research session's terminal
// frames, as its last sync answer said.
func (e *Engine) SetReplay(on bool) { e.replay.Store(on) }

// Research reports whether protocol decoys capture for research.
func (e *Engine) Research() bool { return e.research.Load() }

// SetUploads sets where files written to the SMB decoy go, with the id of the
// connection's event; nil (the manager does not take them) turns uploads off.
func (e *Engine) SetUploads(sink func(event string, files []Upload)) {
	if sink == nil {
		e.uploads.Store(nil)
		return
	}
	e.uploads.Store(&sink)
}

// takesUploads says whether the SMB decoy may accept files: research capture
// and a manager that takes them.
func (e *Engine) takesUploads() bool { return e.research.Load() && e.uploads.Load() != nil }

// plan is what a connection is served with; it is swapped atomically when a
// reconcile keeps the socket but changes the manifest or revision.
type plan struct {
	revision int
	listener wire.Listener
	manifest *wire.Manifest
}

type server struct {
	id    string // the listener's; it has a server for each address of listen_on
	port  int
	proto string
	ttl   int // of what the socket sends
	ln    net.Listener
	pcs   []net.PacketConn // a packet (UDP) protocol decoy's sockets (packetSockets), instead of ln
	plan  atomic.Pointer[plan]
	slots chan struct{}
	quit  chan struct{}
	done  chan struct{} // closed when the accept loop has returned

	connMu   sync.Mutex
	conns    map[net.Conn]struct{}
	handlers sync.WaitGroup
}

// New returns an engine that binds listeners on bind and passes events to sink.
// sink is called from connection goroutines and must be safe for concurrent use.
func New(bind string, sink func(wire.Event)) *Engine {
	return &Engine{
		bind:    bind,
		sink:    sink,
		open:    System{},
		servers: map[string]*server{},
		reached: map[string]time.Time{},
		hosted:  map[string]*hostedEntry{},
		timing:  defaultTiming,

		headTimeout: readTimeout,
		streamTime:  streamReadTime,
	}
}

// Reconcile makes the running listeners match m and returns each listener's
// state. A nil manifest stops everything. A listener whose port and protocol
// are unchanged keeps its socket and starts serving the new revision. When a
// listener cannot be (re)started, its previous socket, if any, keeps serving
// its previous revision and the state reports that revision and port.
func (e *Engine) Reconcile(m *wire.Manifest, revision int) map[string]wire.State {
	e.mu.Lock()
	defer e.mu.Unlock()
	// Like the sensor's dict: manifest order of first appearance, last
	// definition wins, so port contention resolves the same way every time.
	e.planned.Store(m)
	e.names.set(e.who(), m)
	wanted := map[string]wire.Listener{}
	var order []string
	if m != nil {
		for _, l := range m.Listeners {
			// A file listener is not a socket: the filedecoy manager serves
			// it and reports its files, so it has no entry here at all.
			if l.Protocol == FileProtocol {
				continue
			}
			if _, seen := wanted[l.ID]; !seen {
				order = append(order, l.ID)
			}
			wanted[l.ID] = l
		}
	}
	states := map[string]wire.State{}
	if e.closed {
		for _, id := range order {
			states[id] = wire.State{Reason: reasonStopped}
		}
		return states
	}
	// Stop removed listeners first so their ports are free for this pass.
	sockets := map[string][]socket{}
	keys := map[string]bool{}
	for id, l := range wanted {
		if !isHosted(l.Protocol) {
			sockets[id] = socketsOf(l)
			for _, k := range sockets[id] {
				keys[k.key] = true
			}
		}
	}
	for key, s := range e.servers {
		if !keys[key] {
			delete(e.servers, key)
			e.stop(s)
		}
	}
	for id, h := range e.hosted {
		if l, ok := wanted[id]; !ok || l.Protocol != h.protocol {
			e.stopHosted(id)
		}
	}
	for _, id := range order {
		l := wanted[id]
		next := &plan{revision: revision, listener: l, manifest: m}
		if isHosted(l.Protocol) {
			states[id] = e.reconcileHosted(id, next)
			continue
		}
		// The state of a listener with several addresses is that of the first
		// that is not served, if any.
		for i, k := range sockets[id] {
			if st := e.serve(k, next); i == 0 || states[id].Ready && !st.Ready {
				states[id] = st
			}
		}
		if st := states[id]; st.Ready && l.Protocol == HTTPSProtocol {
			// It serves, but not with the certificate its owner meant.
			_, st.Reason = ownCertificate(id)
			states[id] = st
		}
	}
	return states
}

// ttlAt is the TTL a listener's socket answers with: that of the server it is
// at address, or, on a socket for every address, of the one it is everywhere.
func (e *Engine) ttlAt(l wire.Listener, address string) int {
	at, _ := netip.ParseAddr(address)
	return e.names.of(l.ID, at).ttlFor(l.Protocol)
}

// socket is one address a listener is served on; "" is the agent's own.
type socket struct{ key, address string }

func socketsOf(l wire.Listener) []socket {
	if len(l.ListenOn) == 0 {
		return []socket{{key: l.ID}}
	}
	var out []socket
	for _, a := range l.ListenOn {
		out = append(out, socket{key: l.ID + "@" + a, address: a})
	}
	return out
}

// serve makes one socket serve next: the running one if it still fits.
func (e *Engine) serve(k socket, next *plan) wire.State {
	l, old := next.listener, e.servers[k.key]
	if old != nil && l.Port != nil && old.port == *l.Port && old.proto == l.Protocol {
		if old.ttl == e.ttlAt(l, k.address) {
			old.plan.Store(next)
			return ready(next.revision, *l.Port)
		}
		// Another system now: its socket has to be a new one, on the same port.
		delete(e.servers, k.key)
		e.stop(old)
		old = nil
	}
	s, reason := e.start(k.address, next)
	if s == nil {
		if k.address != "" {
			reason += " on " + k.address
		}
		st := wire.State{Reason: reason}
		if old != nil {
			p := old.plan.Load()
			st.Actual, st.Port = intPtr(p.revision), intPtr(old.port)
		}
		return st
	}
	if old != nil {
		e.stop(old)
	}
	e.servers[k.key] = s
	return ready(next.revision, s.port)
}

// Reached returns when each running listener last accepted a connection.
func (e *Engine) Reached() map[string]time.Time {
	e.reachedMu.Lock()
	defer e.reachedMu.Unlock()
	out := make(map[string]time.Time, len(e.reached))
	for k, v := range e.reached {
		out[k] = v
	}
	return out
}

// Close stops every listener, closes open connections and waits for their
// handlers. It is safe to call more than once; every call waits.
func (e *Engine) Close() {
	e.once.Do(func() {
		e.mu.Lock()
		e.closed = true
		for id, s := range e.servers {
			delete(e.servers, id)
			e.stop(s)
		}
		for id := range e.hosted {
			e.stopHosted(id)
		}
		e.mu.Unlock()
	})
}

func ready(revision, port int) wire.State {
	return wire.State{Ready: true, Actual: intPtr(revision), Port: intPtr(port)}
}

func intPtr(v int) *int { return &v }

// start opens the socket of p's listener on address, or on the one the agent
// listens on when that is "".
func (e *Engine) start(address string, p *plan) (*server, string) {
	l := p.listener
	proto, isProto := protocols[l.Protocol]
	if !isWeb(l.Protocol) && l.Protocol != "tcp" && !isProto {
		return nil, reasonUnsupported
	}
	if l.Port == nil || *l.Port < 0 || *l.Port > 65535 || (*l.Port == 0 && !e.anyPort) {
		return nil, reasonBind
	}
	port := *l.Port
	s := &server{
		id:    l.ID,
		port:  port,
		proto: l.Protocol,
		ttl:   e.ttlAt(l, address),
		slots: make(chan struct{}, maxConns),
		quit:  make(chan struct{}),
		done:  make(chan struct{}),
		conns: map[net.Conn]struct{}{},
	}
	s.plan.Store(p)
	if address == "" {
		address = e.bind
	} else if at, err := netip.ParseAddr(address); err != nil || !mayListen(e.bind, at) {
		return nil, reasonAddress
	}
	address = net.JoinHostPort(address, strconv.Itoa(port))
	// The socket answers with the TTL of the host the decoy claims to be: 128
	// for the Windows protocols, 64 otherwise (persona.go). The SYN-ACK and
	// every connection accepted take it from the listening socket.
	want := Socket{Network: "tcp", Address: address, TTL: s.ttl}
	if isProto && proto.packet != nil {
		want.Where = true
		pcs, err := packetSockets(e.open, want)
		if err != nil {
			return nil, reasonBind
		}
		s.pcs = pcs
		go e.packets(s, proto)
		return s, ""
	}
	ln, err := e.open.Listen(want)
	if err != nil {
		return nil, reasonBind
	}
	s.ln = ln
	if l.Protocol == "mysql" || l.Protocol == "ssh" {
		go e.warm(l)
	}
	go e.accept(s)
	return s, ""
}

// stop closes the socket, cuts every connection it accepted and waits for
// their handlers, so the listener emits nothing once stop returns.
func (e *Engine) stop(s *server) {
	close(s.quit)
	if s.ln != nil {
		s.ln.Close()
	}
	for _, pc := range s.pcs {
		pc.Close()
	}
	<-s.done
	// The accept loop has returned, so no connection or handler can be added.
	s.connMu.Lock()
	for c := range s.conns {
		c.Close()
	}
	s.connMu.Unlock()
	s.handlers.Wait()
	e.reachedMu.Lock()
	if !e.serves(s) {
		delete(e.reached, s.id)
	}
	e.reachedMu.Unlock()
}

// serves says whether another socket serves the listener of s.
func (e *Engine) serves(s *server) bool {
	for _, other := range e.servers {
		if other != s && other.id == s.id {
			return true
		}
	}
	return false
}

// stopped reports whether err ends a read loop; any other error is waited
// out, rather than spun on.
func (s *server) stopped(err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return true
	}
	select {
	case <-s.quit:
		return true
	case <-time.After(5 * time.Millisecond):
		return false
	}
}

func (e *Engine) accept(s *server) {
	defer close(s.done)
	backoff := 5 * time.Millisecond
	for {
		c, err := s.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Typically descriptor exhaustion: wait rather than spin.
			select {
			case <-s.quit:
				return
			case <-time.After(backoff):
			}
			backoff = min(2*backoff, time.Second)
			continue
		}
		backoff = 5 * time.Millisecond
		select {
		case s.slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		// Recorded here, not in the handler, so stop's removal of this entry
		// cannot be undone by a late handler.
		e.reachedMu.Lock()
		e.reached[s.id] = time.Now().UTC()
		e.reachedMu.Unlock()
		s.connMu.Lock()
		s.conns[c] = struct{}{}
		s.connMu.Unlock()
		s.handlers.Add(1)
		go e.handle(s, c)
	}
}

func (e *Engine) handle(s *server, c net.Conn) {
	defer s.handlers.Done()
	defer func() { <-s.slots }()
	defer func() {
		s.connMu.Lock()
		delete(s.conns, c)
		s.connMu.Unlock()
		c.Close()
	}()
	// A hostile request must never take the agent down, but the lost hit must
	// be visible. Only the listener and the panic are logged, never request
	// bytes: a runtime error's message holds none, any other value is reduced
	// to its type.
	defer func() {
		if r := recover(); r != nil {
			detail := fmt.Sprintf("%T", r)
			if re, ok := r.(runtime.Error); ok {
				detail = re.Error()
			}
			log.Printf("listener %s: connection handler panicked (%s); hit not recorded", s.id, detail)
		}
	}()
	p := s.plan.Load()
	h := hit{e: e, p: p, peer: peerIP(c.RemoteAddr()), local: e.decoys.local(c.LocalAddr()), quit: s.quit,
		who: e.whoAt(p.listener.ID, c.LocalAddr())}
	switch p.listener.Protocol {
	case "http":
		serveHTTP(c, h)
	case HTTPSProtocol:
		serveHTTPS(c, h)
	case "tcp":
		if p.listener.Tarpit && tarpitTCP(c, h) {
			return
		}
		serveTCP(c, h)
	default:
		if proto, ok := protocols[p.listener.Protocol]; ok && proto.stream != nil {
			serveProtocol(c, h, proto)
		}
	}
}

// hit carries what every event from one connection shares. local is the
// decoy host address the connection reached, if it reached one.
type hit struct {
	e     *Engine
	p     *plan
	peer  string
	local string
	quit  <-chan struct{} // closed when the listener stops; nil when it never does (tests)
	greet *tlsSigns       // how the client greeted, of an HTTPS decoy
	who   *Persona        // who the decoy says it is; nil means the engine's persona (tests)
}

func (h hit) persona() *Persona {
	if h.who != nil {
		return h.who
	}
	return h.e.who()
}

func (h hit) emit(placement *string, action, outcome string, detail *wire.Detail) {
	h.emitAt(time.Now(), placement, action, outcome, detail)
}

// emitAt sends the event and returns its id.
func (h hit) emitAt(at time.Time, placement *string, action, outcome string, detail *wire.Detail) string {
	if h.local != "" && detail != nil {
		if detail.Stream != nil {
			detail.Stream.Local = h.local
		}
		if detail.HTTP != nil {
			detail.HTTP.Local = h.local
		}
	}
	detail = finish(detail, int(h.e.detailVersion.Load()), h.e.research.Load())
	if detail != nil && detail.Session != nil && !h.e.replay.Load() {
		detail.Session.Cast = nil
	}
	id := newUUID()
	h.e.sink(wire.Event{
		Version:   1,
		ID:        id,
		Revision:  h.p.revision,
		Observed:  at.UTC(),
		Detail:    detail,
		Listener:  h.p.listener.ID,
		Peer:      h.peer,
		Placement: placement,
		Action:    action,
		Outcome:   outcome,
	})
	return id
}

// peerIP returns the remote IP, with IPv4-mapped IPv6 written as IPv4.
func peerIP(a net.Addr) string {
	if u, ok := a.(*net.UDPAddr); ok {
		return ipString(u.IP)
	}
	t, ok := a.(*net.TCPAddr)
	if !ok {
		host, _, _ := net.SplitHostPort(a.String())
		return host
	}
	if v4 := t.IP.To4(); v4 != nil {
		return v4.String()
	}
	return t.IP.String()
}

func newUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// addr is the bound address of a running listener, for tests.
func (e *Engine) addr(id string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if s := e.servers[id]; s != nil {
		if s.pcs != nil {
			return s.pcs[0].LocalAddr().String()
		}
		return s.ln.Addr().String()
	}
	return ""
}
