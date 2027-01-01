package apart

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// theirs is what a process in an intruder's hands writes, and nothing else.
type theirs struct{ io.Reader }

func (theirs) Write(b []byte) (int, error) { return len(b), nil }
func (theirs) Close() error                { return nil }

func message(f frame, body any) []byte {
	f.Body, _ = json.Marshal(body)
	raw, _ := json.Marshal(f)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(raw))), raw...)
}

// kept holds the decoys' keys and says when a name leads elsewhere.
type kept struct {
	t  testing.TB
	mu sync.Mutex
	n  map[string][]byte
}

var mayKeep = regexp.MustCompile(`^(?:[0-9a-f]{24}\.pem|own/web\.(?:crt|key))$`)

func (k *kept) Read(name string) ([]byte, string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !mayKeep.MatchString(name) {
		k.t.Errorf("it reads %q", name)
	}
	if b, ok := k.n[name]; ok {
		return b, "1", nil
	}
	return nil, "", io.ErrUnexpectedEOF
}

func (k *kept) Write(name string, data []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !mayKeep.MatchString(name) || strings.HasPrefix(name, "own/") || len(data) > 64<<10 {
		k.t.Errorf("it writes %d bytes to %q", len(data), name)
	}
	k.n[name] = data
	return nil
}

// hostile serves what the process wrote, as the agent does, and returns the
// events that came through.
func hostile(t testing.TB, written []byte) []wire.Event {
	var mu sync.Mutex
	var out []wire.Event
	port := 8443
	r := &Remote{o: Options{Bind: "127.0.0.1", Files: &kept{t: t, n: map[string][]byte{}}, Sink: func(ev wire.Event) {
		mu.Lock()
		defer mu.Unlock()
		out = append(out, ev)
	}}}
	c := &child{hello: make(chan hello, 1), allowed: []*wire.Manifest{{Listeners: []wire.Listener{
		{ID: "web", Protocol: "https", Port: &port}, {ID: "files", Protocol: listener.FileProtocol}}}}}
	c.link = newLink(theirs{bytes.NewReader(written)}, func(op string, body json.RawMessage) (any, error) { return r.serve(c, op, body) })
	c.link.most, c.link.mostOf = noteMax, callMax
	c.link.run()
	for range servedAtOnce { // Until every call is answered.
		c.link.serving <- struct{}{}
	}
	return out
}

// FuzzLink: whatever the decoys' process writes, the agent stands, takes only
// events that a decoy of the plan can have, and touches no file but their keys.
func FuzzLink(f *testing.F) {
	id := "01234567-89ab-4cde-8f01-23456789abcd"
	key := []byte("-----BEGIN PRIVATE KEY-----")
	event := message(frame{Op: "event"}, wire.Event{ID: id, Listener: "web", Observed: time.Now()})
	for _, seed := range [][]byte{
		event, message(frame{Op: "hello"}, hello{Version: "test"}),
		message(frame{ID: 1, Op: "open"}, listener.Socket{Network: "tcp", Address: "127.0.0.1:8443", TTL: 64}),
		message(frame{ID: 2, Op: "read"}, keyFile{Name: "own/web.key"}), message(frame{ID: 3, Op: "read"}, keyFile{Name: "../credential"}),
		message(frame{ID: 4, Op: "write"}, keyFile{Name: strings.Repeat("a", 24) + ".pem", Data: key}),
		message(frame{ID: 5, Op: "reply"}, question{Surface: "shell", Input: "id"}), message(frame{Op: "upload"}, upload{Event: id}),
		message(frame{ID: 1, Done: true}, nil), {0xff, 0xff, 0xff, 0xff}, {0, 0, 0, 2, '{', '}'}, append(event[:len(event):len(event)], event...),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, written []byte) {
		for _, ev := range hostile(t, written) {
			if ev.Listener != "web" || ev.Actor != nil || !idForm.MatchString(ev.ID) || time.Since(ev.Observed).Abs() > skewMax+time.Minute {
				t.Errorf("took %+v", ev)
			}
		}
	})
}

// A process that sends more than any decoy has to say is cut off before the
// agent has it in memory many times over.
func TestTheAgentTakesNoGiantMessages(t *testing.T) {
	id := "01234567-89ab-4cde-8f01-23456789abcd"
	good := message(frame{Op: "event"}, wire.Event{ID: id, Listener: "web", Observed: time.Now()})
	giant := message(frame{Op: "event"}, wire.Event{ID: id, Listener: "web", Action: strings.Repeat("a", 1<<20)})
	if got := hostile(t, append(append([]byte{}, giant...), good...)); len(got) != 1 || len(got[0].Action) > 0 {
		t.Errorf("took %d events", len(got))
	}
	for what, b := range map[string][]byte{
		"a request": message(frame{ID: 9, Op: "reply"}, question{Input: strings.Repeat("a", 1<<20)}),
		"an answer": message(frame{ID: 9, Done: true}, strings.Repeat("a", 1<<20)),
		"a note":    message(frame{Op: "upload"}, upload{Event: id, File: listener.Upload{Data: make([]byte, 20<<20)}}),
	} {
		if got := hostile(t, append(b, good...)); len(got) != 0 {
			t.Errorf("%s of %d bytes did not end the link", what, len(b))
		}
	}
	// The largest file the SMB decoy takes still arrives.
	r := &Remote{}
	arrived := 0
	r.uploads = func(_ string, files []listener.Upload) { arrived = len(files[0].Data) }
	c := &child{passed: &net.UnixConn{}}
	whole := message(frame{Op: "upload"}, upload{Event: id, File: listener.Upload{Share: "s", Name: "n", Data: make([]byte, listener.UploadMax)}})
	l := newLink(theirs{bytes.NewReader(whole)}, func(op string, body json.RawMessage) (any, error) { return r.serve(c, op, body) })
	l.most, l.mostOf = noteMax, callMax
	l.run()
	if arrived != listener.UploadMax {
		t.Errorf("%d bytes of the largest file arrived", arrived)
	}
}
