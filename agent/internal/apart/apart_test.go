package apart

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The decoys' process of these tests is the test program itself.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == Command {
		if os.Getenv(bindVar) == takenOver {
			go intrude()
		}
		if err := Work("test"); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

type events struct {
	mu   sync.Mutex
	list []wire.Event
}

func (e *events) add(ev wire.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.list = append(e.list, ev)
}

func (e *events) of(id string) (out []wire.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ev := range e.list {
		if ev.Listener == id {
			out = append(out, ev)
		}
	}
	return out
}

func remote(t *testing.T) (*Remote, *events) {
	t.Helper()
	return remoteAt(t, "127.0.0.1")
}

func remoteAt(t *testing.T, bind string) (*Remote, *events) {
	t.Helper()
	if err := able(); err != nil {
		if os.Getenv("DF_REQUIRE_PRIVILEGED") == "1" && runtime.GOOS != "windows" { // There the service's own test shows it (winsvc).
			t.Fatal(err)
		}
		t.Skip(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	seen := &events{}
	r, err := Start(Options{Exe: exe, Version: "test", Bind: bind, Files: listener.Folder(t.TempDir()), Sink: seen.add})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	r.SetPersona(listener.NewPersona(7, "CORP", time.Now()))
	r.SetDetail(true)
	return r, seen
}

// given are the ports this run has handed out: the system may give a closed one
// again, and two decoys of one plan would then fight for it.
var given sync.Map

func freePort(t *testing.T) int {
	t.Helper()
	for range 10000 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		if _, again := given.LoadOrStore(port, true); !again {
			return port
		}
	}
	t.Fatal("no port is left that this run was not given yet")
	return 0
}

func at(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }

func ask(t *testing.T, network string, port int, send string) string {
	t.Helper()
	c, err := net.DialTimeout(network, at(port), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, send)
	b := make([]byte, 512)
	n, _ := c.Read(b)
	return string(b[:n])
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal(what)
}

func TestTheDecoysRunWithoutRightsAndServeThePlan(t *testing.T) {
	r, seen := remote(t)
	ports := map[string]int{"telnet": freePort(t), "https": freePort(t), "sip": freePort(t), "tcp": freePort(t)}
	banner := "220 ready"
	m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{"secret": "what is in a bait file"},
		Placements: []wire.Placement{{ID: "f", Listener: "files", Asset: "secret", FileName: "a.txt", FileLocation: "documents"}}}
	for _, id := range []string{"telnet", "https", "sip", "tcp"} {
		port := ports[id]
		l := wire.Listener{ID: id, Protocol: id, Port: &port}
		if id == "tcp" {
			l.Banner = banner
		}
		m.Listeners = append(m.Listeners, l)
	}
	m.Listeners = append(m.Listeners, wire.Listener{ID: "files", Protocol: listener.FileProtocol})
	states := r.Reconcile(m, 3)
	for id, port := range ports {
		if st := states[id]; !st.Ready || st.Port == nil || *st.Port != port || *st.Actual != 3 {
			t.Fatalf("%s: %+v", id, st)
		}
	}
	if len(states) != 4 {
		t.Fatalf("%v", states)
	}
	if bytes.Contains(r.raw, []byte("bait file")) {
		t.Fatal("the decoys are told what is in a bait file")
	}
	checkRights(t, r.current().cmd.Process.Pid)

	if got := ask(t, "tcp", ports["tcp"], "hello\r\n"); !strings.Contains(got, banner) {
		t.Fatalf("banner %q", got)
	}
	options := "OPTIONS sip:100@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK1\r\nFrom: <sip:a@h>;tag=1\r\n" +
		"To: <sip:100@h>\r\nCall-ID: 1@h\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
	if got := ask(t, "udp", ports["sip"], options); !strings.HasPrefix(got, "SIP/2.0 ") {
		t.Fatalf("no answer over UDP: %q", got)
	}
	cert := certificate(t, ports["https"])
	for id := range ports {
		if id != "telnet" {
			eventually(t, "no event of "+id, func() bool { return len(seen.of(id)) > 0 })
			if ev := seen.of(id)[0]; ev.Revision != 3 || ev.Peer != "127.0.0.1" {
				t.Fatalf("%+v", ev)
			}
		}
	}
	if _, ok := r.Reached()["tcp"]; !ok {
		t.Fatalf("reached %v", r.Reached())
	}

	// It is started again when it dies, as it was, with the certificate it had.
	first := r.current().cmd.Process.Pid
	end(r.current().cmd.Process)
	eventually(t, "not started again", func() bool {
		c := r.current()
		if c == nil || c.cmd.Process.Pid == first {
			return false
		}
		conn, err := net.Dial("tcp", at(ports["https"]))
		if err == nil {
			conn.Close()
		}
		return err == nil
	})
	if again := certificate(t, ports["https"]); !bytes.Equal(cert, again) {
		t.Fatal("another certificate after a restart")
	}
	if st := r.Reconcile(m, 3); !st["sip"].Ready {
		t.Fatalf("%+v", st)
	}

	r.Reconcile(nil, 0)
	if c, err := net.Dial("tcp", at(ports["tcp"])); err == nil {
		c.Close()
		t.Fatal("a decoy outlives its plan")
	}
	last := r.current()
	r.Close()
	select {
	case <-last.ended:
	default:
		t.Fatal("the process outlives Close")
	}
}

// An agent that is killed takes its decoys along, at once and whoever is
// connected: nothing they saw could be told any more.
func TestTheDecoysEndWithTheirAgent(t *testing.T) {
	first, _ := remote(t) // Skips where there is no such process.
	first.Close()
	exe, _ := os.Executable()
	port := freePort(t)
	m := &wire.Manifest{Listeners: []wire.Listener{{ID: "pit", Protocol: "telnet", Port: &port}}}
	for _, p := range listener.Protocols() {
		each := freePort(t)
		m.Listeners = append(m.Listeners, wire.Listener{ID: p, Protocol: p, Port: &each})
	}
	r := &Remote{o: Options{Bind: "127.0.0.1", Files: listener.Folder(t.TempDir()), Sink: func(wire.Event) {}}}
	c := &child{hello: make(chan hello, 1), allowed: []*wire.Manifest{m}, cmd: exec.Command(exe, Command)}
	c.cmd.Dir, c.cmd.Env = rootDir, append(environment(), bindVar+"=127.0.0.1")
	rw, passed, err := start(c.cmd)
	if err != nil {
		t.Fatal(err)
	}
	c.passed = passed
	c.link = newLink(rw, func(op string, body json.RawMessage) (any, error) { return r.serve(c, op, body) })
	go c.link.run()
	if err := c.link.call("plan", planned{Manifest: m, Revision: 1}, nil, planTime); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", at(port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	begin, ended := time.Now(), make(chan error, 1)
	go func() { ended <- c.cmd.Wait() }()
	rw.Close() // All that is left of an agent that was killed.
	select {
	case err := <-ended:
		if took := time.Since(begin); err != nil || took > 3*time.Second { // The race detector alone waits one.
			t.Fatalf("%v after %v", err, took)
		}
	case <-time.After(5 * time.Second):
		c.cmd.Process.Kill()
		t.Fatal("they go on without it")
	}
}

func certificate(t *testing.T, port int) []byte {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := client.Get("https://" + at(port) + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.TLS.PeerCertificates[0].Raw
}

// What a decoy taken over could ask for: nothing outside the plan.
func TestTheAgentGivesADecoyTakenOverNothingMore(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "tls", "own"), 0o700)
	os.WriteFile(filepath.Join(dir, "credential"), []byte("the agent's credential"), 0o600)
	os.WriteFile(filepath.Join(dir, "tls", "own", "other.key"), []byte("a key"), 0o600)
	seen := &events{}
	r := &Remote{o: Options{Bind: "127.0.0.1", Files: listener.Folder(filepath.Join(dir, "tls")), Sink: seen.add}}
	port := 8443
	c := &child{passed: &net.UnixConn{}, allowed: []*wire.Manifest{{Listeners: []wire.Listener{{ID: "web", Protocol: "https", Port: &port},
		{ID: "files", Protocol: listener.FileProtocol}}}}}
	say := func(op string, body any) (any, error) {
		raw, _ := json.Marshal(body)
		return r.serve(c, op, raw)
	}
	for _, s := range []listener.Socket{
		{Network: "tcp", Address: "127.0.0.1:22", TTL: 64}, {Network: "udp", Address: "127.0.0.1:8443", TTL: 64},
		{Network: "tcp", Address: "0.0.0.0:8443", TTL: 64}, {Network: "unix", Address: "127.0.0.1:8443", TTL: 64},
		{Network: "tcp", Address: "localhost:8443", TTL: 64}, {Network: "tcp", Address: "127.0.0.1:8443"},
	} {
		if _, err := say("open", s); err == nil || !strings.Contains(err.Error(), "not a socket of the plan") {
			t.Errorf("open %+v: %v", s, err)
		}
	}
	for _, name := range []string{"../credential", "credential", "own/other.key", "own/../../credential", "own/web.pem", "own\\web.key", "/etc/shadow", ""} {
		if out, err := say("read", keyFile{Name: name}); err == nil {
			t.Errorf("read %q: %+v", name, out)
		}
	}
	key := []byte("-----BEGIN PRIVATE KEY-----")
	for _, f := range []keyFile{{Name: "own/web.key", Data: key}, {Name: "../agent.json", Data: key},
		{Name: strings.Repeat("a", 24) + ".pem", Data: []byte("#!/bin/sh")}, {Name: strings.Repeat("a", 24) + ".pem", Data: append(key, make([]byte, 65<<10)...)}} {
		if _, err := say("write", f); err == nil {
			t.Errorf("wrote %q", f.Name)
		}
	}
	// Nor the host's disk: keys that were not there before end somewhere, and those that were can still be written.
	made := func(n int) string { return fmt.Sprintf("%024x.pem", n) }
	for n := range newKeysMax {
		if _, err := say("write", keyFile{Name: made(n), Data: key}); err != nil {
			t.Fatalf("key %d: %v", n, err)
		}
	}
	if _, err := say("write", keyFile{Name: made(newKeysMax), Data: key}); err == nil {
		t.Error("a decoy may write keys without end")
	}
	c.link = nil // Another process of the same agent, after this one was killed.
	if _, err := say("write", keyFile{Name: made(newKeysMax + 1), Data: key}); err == nil {
		t.Error("a new process begins to count again")
	}
	if _, err := say("write", keyFile{Name: made(3), Data: append(key, "\nrenewed"...)}); err != nil {
		t.Errorf("a renewed key: %v", err)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "tls")); len(left) != newKeysMax+1 { // And the folder "own".
		t.Errorf("%d files", len(left))
	}
	id := "01234567-89ab-4cde-8f01-23456789abcd"
	for _, ev := range []wire.Event{{ID: id, Listener: "files"}, {ID: id, Listener: "other"}, {ID: "x", Listener: "web"},
		{ID: id, Listener: "web", Actor: &wire.Actor{User: "ceo"}}} {
		say("event", ev)
	}
	if got := seen.of("files"); len(seen.list) != 1 || len(got) != 1 {
		t.Errorf("took %+v", seen.list)
	}
	seen.list = nil
	say("event", wire.Event{ID: id, Listener: "web", Observed: time.Now().Add(-48 * time.Hour)})
	if len(seen.list) != 1 || time.Since(seen.list[0].Observed) > time.Minute {
		t.Errorf("an event of another time: %+v", seen.list)
	}
	if _, err := say("run", "id"); err == nil {
		t.Error("an unknown request was served")
	}
}

type loop struct {
	io.Reader
	io.Writer
	closed func()
}

func (l loop) Close() error { l.closed(); return nil }

// A process that stops answering, or that floods, is cut off and never held.
func TestAStuckOrLyingProcessIsCutOff(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	l := newLink(a, func(string, json.RawMessage) (any, error) { return nil, nil })
	go l.run()
	begin := time.Now()
	if err := l.call("plan", planned{}, nil, 100*time.Millisecond); !errors.Is(err, errTimeout) && !errors.Is(err, errClosed) {
		t.Fatal(err)
	}
	if time.Since(begin) > 3*time.Second {
		t.Fatal("held up")
	}
	<-l.done

	closed := false
	lying := newLink(loop{bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff, 1}), io.Discard, func() { closed = true }}, nil)
	if err := lying.run(); err == nil || !closed {
		t.Fatalf("a message of 4 GB: %v", err)
	}
}

func TestAFloodingProcessCannotFillTheLog(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	l := &lines{}
	for range 10 * linesPerMinute {
		l.Write([]byte("x\x1b[2J\n"))
	}
	if l.count != 10*linesPerMinute || l.rest != "" {
		t.Fatalf("%d lines, %q", l.count, l.rest)
	}
	l.Write(bytes.Repeat([]byte("y"), 1<<20))
	if len(l.rest) > 4096 {
		t.Fatalf("keeps %d bytes", len(l.rest))
	}
}

func TestThePlanIsParted(t *testing.T) {
	here, there := split(&wire.Manifest{Listeners: []wire.Listener{{ID: "h", Protocol: listener.DecoyHostProtocol},
		{ID: "p", Protocol: listener.PoisonWatchProtocol}, {ID: "s", Protocol: "smb"}, {ID: "f", Protocol: listener.FileProtocol}}})
	ids := func(m *wire.Manifest) (out []string) {
		for _, l := range m.Listeners {
			out = append(out, l.ID)
		}
		return out
	}
	if !slices.Equal(ids(here), []string{"h", "p"}) || !slices.Equal(ids(there), []string{"s"}) {
		t.Fatalf("%v %v", ids(here), ids(there))
	}
}

// A plan draws a port for each of thirty decoys and more: two of them on one
// number, and one of the two does not answer.
func TestNoPortIsGivenTwice(t *testing.T) {
	seen := map[int]bool{}
	t.Cleanup(func() { // The system has only some thousands: give these back for a run after this one.
		for p := range seen {
			given.Delete(p)
		}
	})
	for range 500 {
		p := freePort(t)
		if seen[p] {
			t.Fatalf("port %d was given twice, after %d", p, len(seen))
		}
		seen[p] = true
	}
}
