package listener

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// What an engine asks of the system: sockets, and files to keep keys in. The
// agent runs its decoys in a process without rights (internal/apart), which
// asks the agent for both.

// Socket is one a decoy listens on. TTL is what it answers with; Where asks a
// UDP socket to say which address a packet was sent to.
type Socket struct {
	Network string `json:"network"`
	Address string `json:"address"`
	TTL     int    `json:"ttl"`
	Where   bool   `json:"where,omitempty"`
}

// Opener opens sockets.
type Opener interface {
	Listen(Socket) (net.Listener, error)
	Packet(Socket) (net.PacketConn, error)
}

// System opens them itself.
type System struct{}

func (s Socket) config() net.ListenConfig {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			setTTL(fd, s.TTL)
			if s.Where {
				askWhere(fd)
			}
		})
	}}
	// Plain TCP, as the servers the decoys claim to be speak: Go's default
	// Multipath TCP would offer MP_CAPABLE, which no Windows server and few
	// Linux services do, and it refuses the TTL.
	lc.SetMultipathTCP(false)
	return lc
}

func (System) Listen(s Socket) (net.Listener, error) {
	lc := s.config()
	return lc.Listen(context.Background(), s.Network, s.Address)
}

func (System) Packet(s Socket) (net.PacketConn, error) {
	lc := s.config()
	return lc.ListenPacket(context.Background(), s.Network, s.Address)
}

// Allowed says whether the plan m has a decoy that listens where s does, for
// an agent that may listen on bind: all that a decoy process may ask for.
func Allowed(bind string, m *wire.Manifest, s Socket) bool {
	at, err := netip.ParseAddrPort(s.Address)
	if err != nil || m == nil || s.TTL < 1 || s.TTL > 255 || !mayListen(bind, at.Addr().Unmap()) {
		return false
	}
	udp := slices.Contains([]string{"udp", "udp4", "udp6"}, s.Network)
	if !udp && s.Network != "tcp" {
		return false
	}
	return slices.ContainsFunc(m.Listeners, func(l wire.Listener) bool {
		return !isHosted(l.Protocol) && l.Protocol != FileProtocol && l.Port != nil && *l.Port == int(at.Port()) &&
			udp == (protocols[l.Protocol].packet != nil)
	})
}

// SetOpener sets where the engine's sockets come from. Before the first plan.
func (e *Engine) SetOpener(o Opener) { e.open = o }

// Hosted says whether a protocol is served by the host rather than a socket.
func Hosted(protocol string) bool { return isHosted(protocol) }

// OnHeld has fn called each time Held changes. It must not call the engine.
func (e *Engine) OnHeld(fn func()) {
	e.decoys.mu.Lock()
	defer e.decoys.mu.Unlock()
	e.decoys.changed = fn
}

// Held is which addresses the engine's decoy hosts hold, by listener.
func (e *Engine) Held() map[string][]string {
	e.decoys.mu.RLock()
	defer e.decoys.mu.RUnlock()
	out := map[string][]string{}
	for id, held := range e.decoys.set {
		out[id] = slices.Sorted(maps.Keys(held))
	}
	return out
}

// Hold tells an engine which addresses another one's decoy hosts hold.
func (e *Engine) Hold(held map[string][]string) {
	set := map[string]map[string]bool{}
	for id, addresses := range held {
		set[id] = map[string]bool{}
		for _, a := range addresses {
			set[id][a] = true
		}
	}
	e.decoys.mu.Lock()
	defer e.decoys.mu.Unlock()
	e.decoys.set = set
}

// Origin is what NewPersona made a persona from.
type Origin struct {
	Seed   uint64    `json:"seed"`
	Domain string    `json:"domain"`
	Now    time.Time `json:"now"`
}

// Origin is what p was made from: NewPersona makes the same one of it again.
func (p *Persona) Origin() Origin { return p.origin }

// Files keeps the decoys' keys, by name: NAME.pem for one the agent made, and
// own/LISTENER.crt and .key for an owner's own certificate.
type Files interface {
	// Read returns a file and something that changes when the file does.
	Read(name string) (data []byte, stamp string, err error)
	Write(name string, data []byte) error
}

// Folder keeps them in a folder.
type Folder string

// at is the path of name, which cannot lead out of the folder.
func (f Folder) at(name string) (string, error) {
	if !fs.ValidPath(name) || !filepath.IsLocal(filepath.FromSlash(name)) {
		return "", fs.ErrInvalid
	}
	return filepath.Join(string(f), filepath.FromSlash(name)), nil
}

func (f Folder) Read(name string) ([]byte, string, error) {
	path, err := f.at(name)
	if err != nil {
		return nil, "", err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, "", err
	}
	if !info.Mode().IsRegular() || info.Size() > keyFileMax {
		return nil, "", errors.New("not a key file")
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- inside the agent's own folder
	return raw, info.ModTime().String() + "|" + strconv.FormatInt(info.Size(), 10), err
}

func (f Folder) Write(name string, data []byte) error {
	path, err := f.at(name)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// keyFileMax bounds a key or certificate file.
const keyFileMax = 256 << 10
