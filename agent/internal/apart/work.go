package apart

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// bindVar tells the decoys' process where the agent may listen.
const bindVar = "DF_BIND"

// Command is the hidden command that runs Work.
const Command = "work"

// What the two sides say to each other.
type (
	hello struct {
		Version string `json:"version"`
		Problem string `json:"problem,omitempty"` // why it did not give its rights up
		Free    string `json:"free,omitempty"`    // why it could open connections
	}
	settings struct {
		Persona *listener.Origin `json:"persona,omitempty"`
		Detail  bool             `json:"detail"`
		Newest  int              `json:"newest"`
		Capture string           `json:"capture"`
		Replay  bool             `json:"replay"`
		Uploads bool             `json:"uploads"`
		Replies bool             `json:"replies"`
		Signs   bool             `json:"signs,omitempty"`
		Trail   string           `json:"trail,omitempty"` // as JSON: settings are compared
	}
	planned struct {
		Same     bool           `json:"same,omitempty"` // the plan sent last, applied again
		Manifest *wire.Manifest `json:"manifest,omitempty"`
		Revision int            `json:"revision"`
		Here     []netip.Addr   `json:"here,omitempty"` // the host's own addresses
	}
	upload struct {
		Event string          `json:"event"`
		File  listener.Upload `json:"file"`
	}
	question struct {
		Surface string            `json:"surface"`
		Session string            `json:"session"`
		Input   string            `json:"input"`
		Persona map[string]string `json:"persona"`
	}
	text struct {
		Text string `json:"text"`
		OK   bool   `json:"ok"`
	}
	keyFile struct {
		Name    string `json:"name"`
		Data    []byte `json:"data,omitempty"`
		Stamp   string `json:"stamp,omitempty"`
		Missing bool   `json:"missing,omitempty"`
	}
)

const (
	askTime   = 10 * time.Second // for a socket or a key
	replyTime = 30 * time.Second // for a decoy reply; the agent gives up sooner
)

// worker is the decoys' side.
type worker struct {
	link   *link
	engine *listener.Engine

	mu      sync.Mutex // one plan at a time
	last    *wire.Manifest
	here    atomic.Pointer[[]netip.Addr]
	setMu   sync.Mutex // one setting at a time
	persona listener.Origin
}

// Work gives up every right this process has, before anything reaches it, and
// serves the decoys the agent on the other end of the link asks for. It
// returns when that agent is gone.
func Work(version string) error {
	log.SetFlags(0) // The agent dates the lines.
	problem := ""
	if err := dropRights(); err != nil {
		problem = err.Error()
	}
	rw, sockets, err := inherited()
	if err != nil {
		return err
	}
	free := ""
	if err := keepIn(); err != nil {
		free = err.Error()
	}
	w := &worker{}
	w.link = newLink(rw, w.handle)
	if err := w.link.tell("hello", hello{Version: version, Problem: problem, Free: free}); err != nil || problem != "" {
		return errors.Join(err, errors.New(problem))
	}
	w.engine = listener.New(os.Getenv(bindVar), func(ev wire.Event) { w.link.tell("event", ev) })
	if sockets != nil {
		w.engine.SetOpener(&asking{link: w.link, passed: sockets})
	}
	listener.KeepKeysIn(&remoteKeys{link: w.link})
	listener.KnowAddresses(func() []netip.Addr { // It has no socket to ask with.
		if here := w.here.Load(); here != nil {
			return *here
		}
		return nil
	})
	w.link.run()
	// Nobody is left to tell anything: ending the process closes every decoy at
	// once. An agent that stops in order has sent an empty plan before.
	return nil
}

func (w *worker) handle(op string, body json.RawMessage) (any, error) {
	switch op {
	case "reached":
		return w.engine.Reached(), nil
	case "set":
		var s settings
		if err := json.Unmarshal(body, &s); err != nil {
			return nil, err
		}
		w.set(s)
	case "held":
		var held map[string][]string
		if err := json.Unmarshal(body, &held); err != nil {
			return nil, err
		}
		w.engine.Hold(held)
	case "plan":
		var p planned
		if err := json.Unmarshal(body, &p); err != nil {
			return nil, err
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		w.here.Store(&p.Here)
		if !p.Same {
			w.last = p.Manifest
		}
		return w.engine.Reconcile(w.last, p.Revision), nil
	default:
		return nil, errors.New("apart: unknown request")
	}
	return nil, nil
}

func (w *worker) set(s settings) {
	w.setMu.Lock()
	defer w.setMu.Unlock()
	if s.Persona != nil && *s.Persona != w.persona {
		w.persona = *s.Persona
		w.engine.SetPersona(listener.NewPersona(s.Persona.Seed, s.Persona.Domain, s.Persona.Now))
	}
	w.engine.SetDetail(s.Detail)
	w.engine.SetCapture(s.Newest, s.Capture)
	w.engine.SetReplay(s.Replay)
	w.engine.SetSigns(s.Signs)
	var trail *wire.Trail
	if s.Trail != "" {
		json.Unmarshal([]byte(s.Trail), &trail)
	}
	w.engine.SetTrail(trail)
	if s.Uploads {
		w.engine.SetUploads(func(event string, files []listener.Upload) {
			for _, f := range files {
				w.link.tell("upload", upload{Event: event, File: f})
			}
		})
	} else {
		w.engine.SetUploads(nil)
	}
	if s.Replies {
		w.engine.SetReplier(func(surface, session, input string, persona map[string]string) (string, bool) {
			var out text
			err := w.link.call("reply", question{surface, session, input, persona}, &out, replyTime)
			return out.Text, err == nil && out.OK
		})
	} else {
		w.engine.SetReplier(nil)
	}
}

// asking has the agent open sockets and hand them over.
type asking struct {
	link   *link
	mu     sync.Mutex // one at a time, so each file is the one asked for
	passed *net.UnixConn
}

func (a *asking) file(s listener.Socket) (*os.File, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.link.call("open", s, nil, askTime); err != nil {
		return nil, err
	}
	return receive(a.passed)
}

func (a *asking) Listen(s listener.Socket) (net.Listener, error) {
	f, err := a.file(s)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return net.FileListener(f)
}

func (a *asking) Packet(s listener.Socket) (net.PacketConn, error) {
	f, err := a.file(s)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return net.FilePacketConn(f)
}

// remoteKeys has the agent keep the decoys' keys.
type remoteKeys struct{ link *link }

func (k *remoteKeys) Read(name string) ([]byte, string, error) {
	var f keyFile
	if err := k.link.call("read", keyFile{Name: name}, &f, askTime); err != nil {
		return nil, "", err
	}
	if f.Missing {
		return nil, "", fs.ErrNotExist
	}
	return f.Data, f.Stamp, nil
}

func (k *remoteKeys) Write(name string, data []byte) error {
	return k.link.call("write", keyFile{Name: name, Data: data}, nil, askTime)
}

// lines logs what the decoys' process writes, a line at a time and only so
// many: a decoy taken over must not fill the host's log.
type lines struct {
	mu     sync.Mutex
	rest   string
	minute time.Time
	count  int
}

const linesPerMinute = 60

func (l *lines) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rest += string(b)
	for {
		line, rest, found := strings.Cut(l.rest, "\n")
		if !found {
			if len(l.rest) < 4096 {
				return len(b), nil
			}
			line, rest = l.rest, ""
		}
		l.rest = rest
		if now := time.Now(); now.Sub(l.minute) >= time.Minute {
			l.minute, l.count = now, 0
		}
		if l.count++; l.count <= linesPerMinute {
			line = strings.Map(func(r rune) rune {
				if r < ' ' || r == 0x7f {
					return ' '
				}
				return r
			}, line)
			log.Printf("decoys: %.400s", line)
		}
	}
}
