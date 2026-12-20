package listener

import (
	"bufio"
	"strings"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

func tarpitEngine(t *testing.T, protocol string) (*Engine, *recorder) {
	t.Helper()
	old := [2]time.Duration{tarpitTick, tarpitHold}
	tarpitTick, tarpitHold = 50*time.Millisecond, 5*time.Second
	t.Cleanup(func() { tarpitTick, tarpitHold = old[0], old[1] })
	m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{},
		Listeners: []wire.Listener{{ID: "pit", Protocol: protocol, Port: intPtr(0), Banner: "SSH-2.0-OpenSSH_9.2p1\r\n",
			Tarpit: true}}}
	if protocol == "http" {
		m.Listeners[0].Banner = ""
	}
	return start(t, m, 1, func(e *Engine) { e.SetDetail(true); e.SetCapture(2, "standard") })
}

func TestATCPTarpitDripsLinesNeverTheBannerAndRecordsTheHit(t *testing.T) {
	e, rec := tarpitEngine(t, "tcp")
	c := dial(t, e.addr("pit"))
	defer c.Close()
	c.Write([]byte("SSH-2.0-libssh_0.9.6\r\n"))
	r := bufio.NewReader(c)
	for i := 0; i < 3; i++ {
		line, err := r.ReadString('\n')
		if err != nil || strings.HasPrefix(line, "SSH-") || len(line) < 5 {
			t.Fatalf("line %d %q %v", i, line, err)
		}
	}
	ev := rec.next(t)
	if ev.Action != "connect" || ev.Detail.Stream.Facts["tarpit"] != "held" || !strings.Contains(ev.Detail.Stream.Excerpt, "libssh") {
		t.Fatalf("%+v %+v", ev, ev.Detail.Stream)
	}
	// Stopping the listener lets go of the held connection at once.
	began := time.Now()
	e.Reconcile(nil, 2)
	if time.Since(began) > 2*time.Second {
		t.Fatalf("stopping took %v", time.Since(began))
	}
	if e.tarpits.Load() != 0 {
		t.Fatal("slot not given back")
	}
}

func TestAnHTTPTarpitRecordsTheRequestThenNeverEndsTheHeaders(t *testing.T) {
	e, rec := tarpitEngine(t, "http")
	c := dial(t, e.addr("pit"))
	defer c.Close()
	c.Write([]byte("GET /admin HTTP/1.1\r\nHost: x\r\nUser-Agent: masscan\r\n\r\n"))
	r := bufio.NewReader(c)
	status, _ := r.ReadString('\n')
	if !strings.HasPrefix(status, "HTTP/1.1 404") {
		t.Fatalf("%q", status)
	}
	if ev := rec.next(t); ev.Action != "GET" || ev.Outcome != "missing" {
		t.Fatalf("%+v", ev)
	}
	for i := 0; i < 4; i++ {
		line, err := r.ReadString('\n')
		if err != nil || line == "\r\n" {
			t.Fatalf("header %d %q %v", i, line, err)
		}
	}
}

func TestPastItsCapATarpitAnswersAsUsual(t *testing.T) {
	e, rec := tarpitEngine(t, "tcp")
	e.tarpits.Store(tarpitMax)
	got := exchange(t, e.addr("pit"), "x\r\n")
	if got != "SSH-2.0-OpenSSH_9.2p1\r\n" {
		t.Fatalf("%q", got)
	}
	if ev := rec.next(t); ev.Detail != nil && ev.Detail.Stream != nil && ev.Detail.Stream.Facts["tarpit"] != "" {
		t.Fatal("not held, so not marked")
	}
}
