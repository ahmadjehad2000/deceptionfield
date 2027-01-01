// Package hitlog writes every hit of this machine's decoys to the machine's
// own log or to a syslog server as well, if its owner says so ("log_hits" in
// agent.json). The manager takes no part in it and cannot switch it off: whoever
// takes the manager over does not get to keep an intrusion here to themselves.
package hitlog

import (
	"cmp"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// Schema names the lines' form.
const Schema = "deceptionfield.hit/1"

const (
	waiting   = 1000             // lines kept while the log cannot be reached
	perMinute = 3000             // and written: a flood must not fill the host's disk
	patience  = 5 * time.Second  // for one line, or a connection
	retryMax  = 30 * time.Second // between attempts
	lastWords = 3 * time.Second  // to write what waits when the agent stops

	// authpriv: what not everybody on the host may read.
	warning, notice = 10*8 + 4, 10*8 + 5
)

// Line is one line. A password is never in it, nor anything made from one.
type Line struct {
	Schema string `json:"schema"`
	Kind   string `json:"kind"` // hit, plan, start or stop
	// Run and N number the lines of one run of the agent: a number left out is
	// a line that did not arrive.
	Run string    `json:"run"`
	N   int       `json:"n"`
	At  time.Time `json:"at"`
	// Lost is how many lines before this one were not written.
	Lost int `json:"lost,omitempty"`

	ID       string      `json:"id,omitempty"` // the event's, as on the manager
	Decoy    string      `json:"decoy,omitempty"`
	Protocol string      `json:"protocol,omitempty"`
	Port     int         `json:"port,omitempty"`
	Peer     string      `json:"peer,omitempty"`
	Action   string      `json:"action,omitempty"`
	Outcome  string      `json:"outcome,omitempty"`
	User     string      `json:"user,omitempty"` // the name tried
	Item     string      `json:"item,omitempty"`
	File     string      `json:"file,omitempty"`
	Actor    *wire.Actor `json:"actor,omitempty"` // who touched the file

	// Of a plan: what the manager took away, and how many decoys are left.
	Removed []string `json:"removed,omitempty"`
	Left    *int     `json:"left,omitempty"`
}

// Log is where the lines go. A nil one writes nothing.
type Log struct {
	kind string
	run  string
	open func() (io.WriteCloser, error)
	now  func() time.Time
	head func(priority int, at time.Time) string

	mu     sync.Mutex
	n      int
	lost   int
	minute time.Time
	count  int
	decoys map[string]wire.Listener
	files  map[string]string
	closed bool

	lines chan message
	done  chan struct{}
	over  chan struct{} // closed when waiting longer makes no sense
}

type message struct {
	priority int
	at       time.Time
	text     []byte
}

// Open makes the log target names: "" is none, "system" this machine's own, and
// udp://, tcp:// or tls://HOST:PORT a syslog server. An error is a target that
// means nothing; one that cannot be reached now is tried again. program is what
// the lines say wrote them; ca, authorities trusted besides the system's.
func Open(target, program string, ca []byte) (*Log, error) {
	if target == "" {
		return nil, nil
	}
	host, _ := os.Hostname()
	l := &Log{now: time.Now, lines: make(chan message, waiting), done: make(chan struct{}), over: make(chan struct{})}
	var id [4]byte
	rand.Read(id[:])
	l.run = hex.EncodeToString(id[:])
	tag := fmt.Sprintf("%s[%d]: ", clean(program), os.Getpid())
	if target == "system" {
		l.kind = "system"
		l.open = func() (io.WriteCloser, error) { return openSystem(program) }
		l.head = func(priority int, at time.Time) string { return systemHead(priority, at, tag) }
	} else {
		u, err := url.Parse(target)
		if err != nil || !slices.Contains([]string{"udp", "tcp", "tls"}, u.Scheme) || u.Hostname() == "" || u.Port() == "" ||
			u.Path != "" || u.User != nil || u.RawQuery != "" {
			return nil, fmt.Errorf(`"log_hits" in agent.json is "system", or a syslog server such as udp://10.0.0.5:514, tcp:// or tls://; not %.80q`, target)
		}
		l.kind = "syslog"
		l.open = func() (io.WriteCloser, error) { return dial(u, ca) }
		l.head = func(priority int, at time.Time) string {
			return fmt.Sprintf("<%d>%s %s %s", priority, at.Local().Format(time.Stamp), cmp.Or(host, "-"), tag)
		}
	}
	go l.write()
	l.put(notice, Line{Kind: "start"})
	return l, nil
}

func dial(u *url.URL, ca []byte) (io.WriteCloser, error) {
	d := net.Dialer{Timeout: patience}
	if u.Scheme == "udp" {
		return d.Dial(u.Scheme, u.Host)
	}
	if u.Scheme == "tcp" {
		c, err := d.Dial(u.Scheme, u.Host)
		if err != nil {
			return nil, err
		}
		return watched(c), nil
	}
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(ca) > 0 {
		roots, err := x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		roots.AppendCertsFromPEM(ca)
		c.RootCAs = roots
	}
	s, err := tls.DialWithDialer(&d, "tcp", u.Host, c)
	if err != nil {
		return nil, err
	}
	return watched(s), nil
}

// stream is a connection that knows when the server has closed it: the first
// line written after that would be lost without an error.
type stream struct {
	net.Conn
	gone atomic.Bool
}

func watched(c net.Conn) *stream {
	s := &stream{Conn: c}
	go func() {
		io.Copy(io.Discard, c)
		s.gone.Store(true)
	}()
	return s
}

func (s *stream) Write(b []byte) (int, error) {
	if s.gone.Load() {
		return 0, net.ErrClosed
	}
	return s.Conn.Write(b)
}

// Kind is "system", "syslog", or "" without a log.
func (l *Log) Kind() string {
	if l == nil {
		return ""
	}
	return l.kind
}

// Serve tells the log what is served now, which it names in its lines, and
// has it say what a manager took away: that is what an intruder who holds the
// manager would do first.
func (l *Log) Serve(listeners []wire.Listener, files map[string]string) {
	if l == nil {
		return
	}
	now := make(map[string]wire.Listener, len(listeners))
	for _, row := range listeners {
		now[row.ID] = row
	}
	var gone []string
	l.mu.Lock()
	for id := range l.decoys {
		if _, still := now[id]; !still {
			gone = append(gone, id)
		}
	}
	for id, path := range l.files {
		if _, still := files[id]; !still {
			gone = append(gone, path)
		}
	}
	l.mu.Unlock()
	if gone != nil {
		slices.Sort(gone)
		left := len(now)
		l.put(warning, Line{Kind: "plan", Removed: gone[:min(len(gone), 20)], Left: &left})
	}
	l.mu.Lock()
	l.decoys, l.files = now, files
	l.mu.Unlock()
}

// Hit writes ev. It never waits.
func (l *Log) Hit(ev wire.Event) {
	if l == nil {
		return
	}
	line := Line{Kind: "hit", ID: ev.ID, Decoy: ev.Listener, Peer: ev.Peer, Action: ev.Action, Outcome: ev.Outcome, At: ev.Observed.UTC()}
	if ev.Actor != nil {
		line.Actor = &wire.Actor{User: cut(ev.Actor.User, 128), Process: cut(ev.Actor.Process, 200), Pid: ev.Actor.Pid}
	}
	if ev.Detail != nil && ev.Detail.Credential != nil {
		line.User = cut(ev.Detail.Credential.Username, 128)
	}
	l.mu.Lock()
	row := l.decoys[ev.Listener]
	line.Protocol = row.Protocol
	if row.Port != nil {
		line.Port = *row.Port
	}
	if ev.Placement != nil {
		line.Item, line.File = *ev.Placement, cut(l.files[*ev.Placement], 300)
	}
	l.mu.Unlock()
	l.put(warning, line)
}

func cut(s string, most int) string {
	if r := []rune(s); len(r) > most {
		return string(r[:most])
	}
	return s
}

func (l *Log) put(priority int, line Line) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	now := l.now()
	if now.Sub(l.minute).Abs() >= time.Minute {
		l.minute, l.count = now, 0
	}
	l.n++
	line.Schema, line.Run, line.N, line.Lost = Schema, l.run, l.n, l.lost
	if line.At.IsZero() {
		line.At = now.UTC()
	}
	text, err := json.Marshal(line)
	if l.count++; err != nil || l.count > perMinute {
		l.lost++
		return
	}
	select {
	case l.lines <- message{priority, now, text}:
		l.lost = 0
	default:
		l.lost++
	}
}

// write writes the lines, each until it is written. A problem is said once.
func (l *Log) write() {
	defer close(l.done)
	var to io.WriteCloser
	wait, said := time.Second, false
	for m := range l.lines {
		raw := []byte(l.head(m.priority, m.at) + string(m.text) + "\n")
		for {
			err := error(nil)
			if to == nil {
				to, err = l.open()
			}
			if err == nil {
				if c, ok := to.(net.Conn); ok {
					c.SetWriteDeadline(time.Now().Add(patience))
				}
				if _, err = to.Write(raw); err == nil {
					if said {
						log.Print("agent: the log of hits is written again")
					}
					wait, said = time.Second, false
					break
				}
				to.Close()
			}
			to = nil
			if !said {
				log.Printf("agent: the log of hits cannot be written, trying again: %v", err)
				said = true
			}
			select {
			case <-l.over:
				return
			case <-time.After(wait):
			}
			wait = min(2*wait, retryMax)
		}
	}
	if to != nil {
		to.Close()
	}
}

// Close writes what waits, for as long as lastWords.
func (l *Log) Close() {
	if l == nil {
		return
	}
	l.put(notice, Line{Kind: "stop"})
	l.mu.Lock()
	l.closed = true
	close(l.lines)
	l.mu.Unlock()
	select {
	case <-l.done:
	case <-time.After(lastWords):
		close(l.over)
	}
}

var errNoSystemLog = errors.New("this machine has no system log")

func clean(program string) string {
	return strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' || r == '[' || r == ':' {
			return '-'
		}
		return r
	}, program)
}
