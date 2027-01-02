package listener

import (
	"fmt"
	"maps"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// What one visitor changed on one decoy, kept for their next connection: a
// server that says OK and has forgotten it a second later is a decoy, and
// tools that attack by themselves check for that. Nobody else sees it: what
// one intruder leaves must not be served to another.
//
// It is in the memory of the decoys' process only, and bounded: visitorsMax
// visitors, the one unseen longest goes first, each for visitorKeeps after
// its last connection, and every part has a bound of its own.
const (
	visitorsMax  = 256
	visitorKeeps = 6 * time.Hour
	visitorText  = 64 << 10 // characters of a part of it
	visitorRows  = 32       // things made in a part of it
)

type visitors struct {
	// shared is set where visitors cannot be told apart, as a proxy in front
	// gives them all its own address: nothing is kept between connections.
	shared atomic.Bool

	mu sync.Mutex
	by map[string]*visitor
}

type visitor struct {
	used    time.Time   // under visitors.mu
	forgets bool        // is for one connection only
	leads   []wire.Lead // what lies in this decoy (trail.go), as they first came

	mu     sync.Mutex // everything below
	redis  *redisStore
	cache  map[string]cached
	cacheN int
	models *ollamaHeld
	docker *dockerHeld
	search *searchHeld
	jobs   []comfyJob
	sql    *sqlHeld
	mongo  *mongoHeld
	kept   map[string]string // MQTT's retained messages, by topic
	in     map[string]string // the accounts they guessed, with the passwords
	mail   map[int]bool      // messages deleted from the POP3 mailbox
	shell  *shellHeld
}

// visitor is what the client of h changed on this decoy before; a new one for
// who was not here yet, and for a hit without an engine (tests).
func (h hit) visitor() *visitor {
	if h.e == nil || h.p == nil {
		return &visitor{}
	}
	if h.shared() {
		return &visitor{forgets: true, leads: h.leads()}
	}
	who := h.peer
	if host, _, err := net.SplitHostPort(who); err == nil {
		who = host
	}
	at := h.local
	if host, _, err := net.SplitHostPort(at); err == nil {
		at = host
	}
	// One address can be several servers (identity.go): whose it was counts too.
	v := h.e.visits.of(fmt.Sprintf("%s|%s|%x|%s", h.p.listener.ID, at, h.persona().Seed, who), time.Now())
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.leads == nil {
		v.leads = h.leads()
	}
	return v
}

// SetShared says that every visitor comes from one address, a proxy's.
func (e *Engine) SetShared(on bool) { e.visits.shared.Store(on) }

func (vs *visitors) of(key string, now time.Time) *visitor {
	vs.mu.Lock()
	defer vs.mu.Unlock()
	if vs.by == nil {
		vs.by = map[string]*visitor{}
	}
	v := vs.by[key]
	if v != nil && now.Sub(v.used) < visitorKeeps {
		v.used = now
		return v
	}
	if v == nil && len(vs.by) >= visitorsMax {
		oldest := ""
		for k, one := range vs.by {
			if now.Sub(one.used) >= visitorKeeps {
				delete(vs.by, k)
			} else if oldest == "" || one.used.Before(vs.by[oldest].used) {
				oldest = k
			}
		}
		if len(vs.by) >= visitorsMax {
			delete(vs.by, oldest)
		}
	}
	v = &visitor{used: now}
	vs.by[key] = v
	return v
}

// shellHeld are the files of a visitor who changed some, and how much they
// have used of what a shell lets them write.
type shellHeld struct {
	fs            map[string]*shellFile
	made, written int
}

// enter gives sh the files this visitor left. A session has a map of its own:
// two at a time do not see each other's, and the later to leave is kept.
func (v *visitor) enter(sh *fakeShell) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.shell != nil {
		sh.fs, sh.made, sh.written = maps.Clone(v.shell.fs), v.shell.made, v.shell.written
		return
	}
	sh.plant(v.leads)
}

// leave keeps sh's files when its visitor changed any.
func (v *visitor) leave(sh *fakeShell) {
	if !sh.changed {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.shell = &shellHeld{fs: sh.fs, made: sh.made, written: sh.written}
}
