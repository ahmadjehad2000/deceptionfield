package apart

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

const (
	helloTime  = 15 * time.Second // to start and give the rights up
	planTime   = 60 * time.Second // to apply a plan
	stopTime   = 5 * time.Second  // to close every decoy
	restartMin = time.Second
	restartMax = 30 * time.Second

	reasonRestarting = "The decoys are being started again"
	// skewMax is how far an event's time may be from the agent's clock.
	skewMax = time.Minute
	// newKeysMax is how many keys the decoys may add while the agent runs. They
	// need one or two for each server they play; a process taken over must not
	// fill the host's disk with them. listener.KeepKeys tidies up at a start.
	newKeysMax = 1024
)

// rarely does something at most once a minute: what a decoy in an intruder's
// hands makes the agent say must not fill the host's log.
type rarely struct {
	mu   sync.Mutex
	last time.Time
}

func (r *rarely) Do(fn func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := time.Now(); r.last.IsZero() || now.Sub(r.last) >= time.Minute {
		r.last = now
		fn()
	}
}

// Options are what the decoys' process is started with.
type Options struct {
	Exe     string // this program
	Version string // which the process must be too
	Bind    string // where the agent may listen
	Files   listener.Files
	Sink    func(wire.Event)
}

// Remote serves a plan's decoys in a process of their own. What needs the
// host's rights and hardly reads what strangers send stays here, in an engine
// beside the agent: the addresses of decoy hosts, and the poisoning watch.
type Remote struct {
	o   Options
	own *listener.Engine

	mu      sync.Mutex // one plan or setting at a time
	set     settings
	uploads func(event string, files []listener.Upload)
	replier listener.Replier
	raw     []byte // the plan sent last, as JSON
	plan    *wire.Manifest
	rev     int
	free    string // why the first process could open connections
	dropped rarely

	keysMu  sync.Mutex
	newKeys int // files the decoys added, whichever process of theirs it was

	childMu sync.Mutex
	child   *child
	closed  bool
	over    chan struct{} // closed once the supervisor is done
}

type child struct {
	cmd    *exec.Cmd
	link   *link
	passed *net.UnixConn // nil where the process opens its own sockets
	hello  chan hello
	ended  chan struct{}
	free   string // why it could open connections

	mu      sync.Mutex
	allowed []*wire.Manifest // the plan served, and the one being applied
}

// Start starts the decoys' process and makes sure it has given its rights up.
// An error says why the decoys cannot be kept apart on this host.
func Start(o Options) (*Remote, error) {
	if err := able(); err != nil {
		return nil, err
	}
	r := &Remote{o: o, own: listener.New(o.Bind, o.Sink), over: make(chan struct{})}
	r.own.OnHeld(func() { go r.hold() })
	c, err := r.spawn()
	if err != nil {
		r.own.Close()
		return nil, err
	}
	r.child, r.free = c, c.free
	go r.supervise(c)
	return r, nil
}

// spawn starts one process and waits for its hello.
func (r *Remote) spawn() (*child, error) {
	c := &child{hello: make(chan hello, 1), ended: make(chan struct{})}
	c.cmd = exec.Command(self(r.o.Exe), Command) // #nosec G204 -- this very program
	c.cmd.Args[0] = r.o.Exe
	c.cmd.Dir = rootDir
	c.cmd.Env = append(environment(), bindVar+"="+r.o.Bind)
	c.cmd.Stderr = &lines{}
	c.cmd.WaitDelay = stopTime
	rw, sockets, err := start(c.cmd)
	if err != nil {
		return nil, fmt.Errorf("their process did not start: %w", err)
	}
	c.passed = sockets
	c.link = newLink(killing{rw, c.cmd}, func(op string, body json.RawMessage) (any, error) { return r.serve(c, op, body) })
	c.link.most, c.link.mostOf = noteMax, callMax
	go func() {
		c.link.run()
		c.cmd.Wait()
		if c.passed != nil {
			c.passed.Close()
		}
		close(c.ended)
	}()
	var h hello
	select {
	case h = <-c.hello:
	case <-c.ended:
		return nil, errors.New("their process ended at once")
	case <-time.After(helloTime):
		h.Problem = "their process gave no sign of life"
	}
	if h.Problem == "" && h.Version != r.o.Version {
		h.Problem = "their process is another version"
	}
	if h.Problem != "" {
		c.link.close()
		<-c.ended
		return nil, errors.New(h.Problem)
	}
	c.free = h.Free
	return c, nil
}

// supervise starts the process again whenever it ends, with the plan and the
// settings it had.
func (r *Remote) supervise(c *child) {
	defer close(r.over)
	wait := restartMin
	for {
		since := time.Now()
		<-c.ended
		r.childMu.Lock()
		r.child = nil
		closed := r.closed
		r.childMu.Unlock()
		if closed {
			return
		}
		if time.Since(since) > restartMax*2 {
			wait = restartMin
		}
		log.Printf("agent: the decoys' process ended (%v); starting it again in %v", c.cmd.ProcessState, wait)
		for {
			time.Sleep(wait)
			wait = min(2*wait, restartMax)
			r.childMu.Lock()
			closed := r.closed
			r.childMu.Unlock()
			if closed {
				return
			}
			next, err := r.spawn()
			if err == nil {
				c = next
				break
			}
			log.Printf("agent: the decoys' process was not started: %v", err)
		}
		r.mu.Lock()
		r.childMu.Lock()
		if r.closed {
			r.childMu.Unlock()
			r.mu.Unlock()
			c.link.close()
			<-c.ended
			return
		}
		r.child = c
		r.childMu.Unlock()
		c.tell("set", r.set)
		c.tell("held", r.own.Held())
		if r.raw != nil {
			r.apply(c, false)
		}
		r.mu.Unlock()
	}
}

// Open says why the decoys' process could open connections of its own; empty
// when it cannot.
func (r *Remote) Open() string { return r.free }

func (r *Remote) current() *child {
	r.childMu.Lock()
	defer r.childMu.Unlock()
	return r.child
}

// change changes the settings and sends them if that made a difference.
// Called with r.mu held.
func (r *Remote) change(f func(*settings)) {
	was := r.set
	f(&r.set)
	if r.set != was {
		if c := r.current(); c != nil {
			c.tell("set", r.set)
		}
	}
}

func (r *Remote) SetPersona(p *listener.Persona) {
	if p == nil {
		return
	}
	r.own.SetPersona(p)
	r.mu.Lock()
	defer r.mu.Unlock()
	from := p.Origin()
	r.change(func(s *settings) { s.Persona = &from })
}

func (r *Remote) Persona() *listener.Persona { return r.own.Persona() }

func (r *Remote) SetDetail(on bool) {
	r.own.SetDetail(on)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.change(func(s *settings) { s.Detail = on })
}

func (r *Remote) SetCapture(version int, level string) {
	r.own.SetCapture(version, level)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.change(func(s *settings) { s.Newest, s.Capture = version, level })
}

func (r *Remote) SetReplay(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.change(func(s *settings) { s.Replay = on })
}

func (r *Remote) SetSigns(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.change(func(s *settings) { s.Signs = on })
}

func (r *Remote) SetTrail(t *wire.Trail) {
	text := ""
	if t = t.Within(); t != nil {
		b, _ := json.Marshal(t)
		text = string(b)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.change(func(s *settings) { s.Trail = text })
}

func (r *Remote) SetUploads(sink func(event string, files []listener.Upload)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.childMu.Lock()
	r.uploads = sink
	r.childMu.Unlock()
	r.change(func(s *settings) { s.Uploads = sink != nil })
}

func (r *Remote) SetReplier(to listener.Replier) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.childMu.Lock()
	r.replier = to
	r.childMu.Unlock()
	r.change(func(s *settings) { s.Replies = to != nil })
}

// Identities are worked out here: they need only the plan and the persona.
func (r *Remote) Identities() []wire.IdentityState { return r.own.Identities() }

// hold tells the decoys which addresses the decoy hosts hold now.
func (r *Remote) hold() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c := r.current(); c != nil {
		c.tell("held", r.own.Held())
	}
}

// split parts a plan: what this side serves, and what the decoys' process
// does, which is not told of bait files and what is in them.
func split(m *wire.Manifest) (here, there *wire.Manifest) {
	if m == nil {
		return nil, nil
	}
	h, t := *m, *m
	h.Listeners, t.Listeners, h.Placements, t.Placements, h.Assets, t.Assets = nil, nil, nil, nil, nil, map[string]string{}
	network := map[string]bool{}
	for _, l := range m.Listeners {
		switch {
		case listener.Hosted(l.Protocol):
			h.Listeners = append(h.Listeners, l)
		case l.Protocol != listener.FileProtocol:
			t.Listeners = append(t.Listeners, l)
			network[l.ID] = true
		}
	}
	for _, p := range m.Placements {
		if network[p.Listener] {
			t.Placements = append(t.Placements, p)
			if a, ok := m.Assets[p.Asset]; ok {
				t.Assets[p.Asset] = a
			}
		}
	}
	return &h, &t
}

// Reconcile is listener.Engine's.
func (r *Remote) Reconcile(m *wire.Manifest, revision int) map[string]wire.State {
	r.mu.Lock()
	defer r.mu.Unlock()
	here, there := split(m)
	states := r.own.Reconcile(here, revision)
	raw, _ := json.Marshal(there)
	same := bytes.Equal(raw, r.raw) && revision == r.rev
	r.raw, r.plan, r.rev = raw, there, revision
	served := map[string]wire.State{}
	if c := r.current(); c != nil {
		served = r.apply(c, same)
	}
	if there != nil {
		for _, l := range there.Listeners {
			st, ok := served[l.ID]
			if !ok {
				st = wire.State{Reason: reasonRestarting}
			}
			if s := []rune(st.Reason); len(s) > 200 {
				st.Reason = string(s[:200])
			}
			states[l.ID] = st
		}
	}
	return states
}

// apply has c serve the plan. Called with r.mu held.
func (r *Remote) apply(c *child, same bool) map[string]wire.State {
	c.mu.Lock()
	c.allowed = append(c.allowed, r.plan)
	c.mu.Unlock()
	p := planned{Same: same, Revision: r.rev, Here: listener.OwnAddresses()}
	if !same {
		p.Manifest = r.plan
	}
	var served map[string]wire.State
	if err := c.link.call("plan", p, &served, planTime); err != nil {
		log.Printf("agent: the decoys did not take the plan: %v", err)
		c.link.close()
		return nil
	}
	c.mu.Lock()
	c.allowed = []*wire.Manifest{r.plan}
	c.mu.Unlock()
	return served
}

// Reached is listener.Engine's.
func (r *Remote) Reached() map[string]time.Time {
	out := r.own.Reached()
	if c := r.current(); c != nil {
		var there map[string]time.Time
		if c.link.call("reached", nil, &there, askTime) == nil {
			now := time.Now().UTC()
			for id, at := range there {
				if c.plans(id) {
					if at.After(now) {
						at = now
					}
					out[id] = at.UTC()
				}
			}
		}
	}
	return out
}

// Close ends every decoy, and returns when no event can follow.
func (r *Remote) Close() {
	r.childMu.Lock()
	r.closed = true
	c := r.child
	r.childMu.Unlock()
	if c != nil {
		// With an empty plan first, so that what it saw last is still told.
		c.link.call("plan", planned{}, nil, stopTime)
		c.link.close()
	}
	<-r.over
	r.own.Close()
}

// tell sends what has to arrive. A process that does not take it is stuck, or
// worse: the call then ends it.
func (c *child) tell(op string, body any) { c.link.call(op, body, nil, askTime) }

// killing ends the process with the link, so that nothing written to a process
// that does not read can hold the agent up.
type killing struct {
	io.ReadWriteCloser
	cmd *exec.Cmd
}

func (k killing) Close() error {
	end(k.cmd.Process)
	return k.ReadWriteCloser.Close()
}

// plans says whether id is a decoy of the plan c serves.
func (c *child) plans(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.allowed {
		if m != nil {
			for _, l := range m.Listeners {
				if l.ID == id {
					return true
				}
			}
		}
	}
	return false
}

func (c *child) may(bind string, s listener.Socket) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.allowed {
		if listener.Allowed(bind, m, s) {
			return true
		}
	}
	return false
}

var (
	keptName = regexp.MustCompile(`^[0-9a-f]{24}\.pem$`)
	ownName  = regexp.MustCompile(`^own/([^/\\]{1,80})\.(?:crt|key)$`)
	idForm   = regexp.MustCompile(`^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
)

// serve answers the decoys' process: everything it can have of the agent.
// Nothing it says is believed further than a decoy's word goes.
func (r *Remote) serve(c *child, op string, body json.RawMessage) (any, error) {
	switch op {
	case "hello":
		var h hello
		if err := json.Unmarshal(body, &h); err != nil {
			return nil, err
		}
		select {
		case c.hello <- h:
		default:
		}
		return nil, nil
	case "event":
		var ev wire.Event
		if len(body) > hitMax || json.Unmarshal(body, &ev) != nil || !idForm.MatchString(ev.ID) || !c.plans(ev.Listener) || ev.Actor != nil {
			r.dropped.Do(func() { log.Print("agent: dropped an event that no decoy of the plan can have") })
			return nil, nil
		}
		if now := time.Now().UTC(); ev.Observed.Sub(now).Abs() > skewMax {
			ev.Observed = now
		}
		r.o.Sink(ev)
		return nil, nil
	case "upload":
		var u upload
		if json.Unmarshal(body, &u) != nil || !idForm.MatchString(u.Event) || len(u.File.Data) > listener.UploadMax {
			return nil, nil
		}
		r.childMu.Lock()
		sink := r.uploads
		r.childMu.Unlock()
		if sink != nil {
			sink(u.Event, []listener.Upload{u.File})
		}
		return nil, nil
	case "reply":
		var q question
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		r.childMu.Lock()
		ask := r.replier
		r.childMu.Unlock()
		if ask == nil {
			return text{}, nil
		}
		out, ok := ask(q.Surface, q.Session, q.Input, q.Persona)
		return text{out, ok}, nil
	case "open":
		var s listener.Socket
		if json.Unmarshal(body, &s) != nil || c.passed == nil || !c.may(r.o.Bind, s) {
			return nil, errors.New("not a socket of the plan")
		}
		return nil, open(c.passed, s)
	case "read", "write":
		var f keyFile
		if err := json.Unmarshal(body, &f); err != nil {
			return nil, err
		}
		own := ownName.FindStringSubmatch(f.Name)
		if !keptName.MatchString(f.Name) && (own == nil || op == "write" || !c.plans(own[1])) {
			return nil, errors.New("not a key of the decoys")
		}
		if op == "write" {
			if len(f.Data) > 64<<10 || !strings.Contains(string(f.Data), "-----BEGIN ") {
				return nil, errors.New("not a key")
			}
			return nil, r.keep(f)
		}
		data, stamp, err := r.o.Files.Read(f.Name)
		if errors.Is(err, fs.ErrNotExist) {
			return keyFile{Missing: true}, nil
		}
		return keyFile{Data: data, Stamp: stamp}, err
	}
	return nil, errors.New("apart: unknown request")
}

// keep writes a key of the decoys: over one that is there, or as one of the
// newKeysMax they may add.
func (r *Remote) keep(f keyFile) error {
	r.keysMu.Lock()
	defer r.keysMu.Unlock()
	if _, _, err := r.o.Files.Read(f.Name); err != nil {
		if r.newKeys >= newKeysMax {
			return errors.New("too many keys")
		}
		r.newKeys++
	}
	return r.o.Files.Write(f.Name, f.Data)
}

// self is the program to run: on Linux the one running now, also when an
// update has just put another in its place.
func self(exe string) string {
	if _, err := os.Stat("/proc/self/exe"); err == nil {
		return "/proc/self/exe"
	}
	return exe
}
