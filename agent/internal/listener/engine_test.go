package listener

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

const banner = "SSH-2.0-OpenSSH_8.9\r\n"

var uuid4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type recorder struct {
	mu     sync.Mutex
	events []wire.Event
	ch     chan wire.Event
}

func newRecorder() *recorder { return &recorder{ch: make(chan wire.Event, 4096)} }

func (r *recorder) sink(ev wire.Event) {
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
	select {
	case r.ch <- ev:
	default:
	}
}

func (r *recorder) next(t *testing.T) wire.Event {
	t.Helper()
	select {
	case ev := <-r.ch:
		return ev
	case <-time.After(5 * time.Second):
		t.Fatal("no event within 5s")
		return wire.Event{}
	}
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.events)
}

func manifest() *wire.Manifest {
	return &wire.Manifest{
		SchemaVersion: 1,
		Assets:        map[string]string{"a1": "secret body\n"},
		Listeners: []wire.Listener{
			{ID: "web", Protocol: "http", Port: intPtr(0)},
			{ID: "ban", Protocol: "tcp", Port: intPtr(0), Banner: banner},
		},
		Placements: []wire.Placement{{ID: "p1", Listener: "web", Asset: "a1", Path: "/reports/q3.txt"}},
	}
}

// start runs an engine on loopback with the port-0 test hook enabled.
func start(t *testing.T, m *wire.Manifest, revision int, configure ...func(*Engine)) (*Engine, *recorder) {
	t.Helper()
	rec := newRecorder()
	e := New("127.0.0.1", rec.sink)
	e.anyPort = true
	e.streamTime = 300 * time.Millisecond
	for _, f := range configure {
		f(e)
	}
	for id, st := range e.Reconcile(m, revision) {
		if !st.Ready {
			t.Fatalf("listener %s not ready: %+v", id, st)
		}
	}
	t.Cleanup(e.Close)
	return e, rec
}

// exchange sends raw bytes and reads until the server closes.
func exchange(t *testing.T, addr, raw string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	if raw != "" {
		if _, err := io.WriteString(c, raw); err != nil {
			t.Fatal(err)
		}
	}
	out, _ := io.ReadAll(c)
	return string(out)
}

func get(t *testing.T, e *Engine, method, target string) string {
	t.Helper()
	return exchange(t, e.addr("web"), method+" "+target+" HTTP/1.1\r\nHost: x\r\n\r\n")
}

var anyDate = regexp.MustCompile(`Date: [^\r]+`)

// dated is an answer without the moment it was given.
func dated(answer string) string { return anyDate.ReplaceAllString(answer, "Date: now") }

// asServer is what the web server that e claims to be answers to get and exchange:
// body with a 200, its own page with an error.
func asServer(e *Engine, status, more, body string, head bool) string {
	host, port, _ := net.SplitHostPort(e.addr("web"))
	n, _ := strconv.Atoi(port)
	s := webServer{name: e.who().HTTPServer, host: "x", port: n}
	if strings.HasPrefix(status, "200") {
		return dated(s.answer(status, "text/plain; charset=utf-8", more, body, head))
	}
	if strings.HasPrefix(status, "400") {
		s.host = host
	}
	return dated(s.refuse(status, more, head))
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

func refused(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return true
	}
	c.Close()
	return false
}

func placementID(ev wire.Event) string {
	if ev.Placement == nil {
		return "<nil>"
	}
	return *ev.Placement
}

func TestServesPlacementAndEmitsEvent(t *testing.T) {
	e, rec := start(t, manifest(), 7)
	before := time.Now().UTC()
	got := get(t, e, "GET", "/reports/q3.txt")
	if want := asServer(e, "200 OK", "", "secret body\n", false); dated(got) != want {
		t.Fatalf("response\n got %q\nwant %q", got, want)
	}
	ev := rec.next(t)
	if ev.Version != 1 || ev.Revision != 7 || ev.Listener != "web" || ev.Peer != "127.0.0.1" ||
		placementID(ev) != "p1" || ev.Action != "GET" || ev.Outcome != "served" {
		t.Fatalf("event %+v", ev)
	}
	if !uuid4.MatchString(ev.ID) {
		t.Fatalf("id %q is not a UUIDv4", ev.ID)
	}
	if ev.Observed.Location() != time.UTC || ev.Observed.Before(before.Add(-time.Second)) || ev.Observed.After(time.Now().Add(time.Second)) {
		t.Fatalf("observed %v", ev.Observed)
	}
	if _, ok := e.Reached()["web"]; !ok {
		t.Fatalf("reached %v lacks web", e.Reached())
	}
}

func TestHeadHasNoBody(t *testing.T) {
	e, rec := start(t, manifest(), 1)
	if got, want := dated(get(t, e, "HEAD", "/reports/q3.txt")), asServer(e, "200 OK", "", "secret body\n", true); got != want {
		t.Fatalf("response\n got %q\nwant %q", got, want)
	}
	if ev := rec.next(t); ev.Action != "HEAD" || ev.Outcome != "headers sent" || placementID(ev) != "p1" {
		t.Fatalf("event %+v", ev)
	}
	if got, want := dated(get(t, e, "HEAD", "/nope")), asServer(e, "404 Not Found", "", "", true); got != want {
		t.Fatalf("missing HEAD\n got %q\nwant %q", got, want)
	}
}

func TestUnknownPathIsMissingWithNullPlacement(t *testing.T) {
	e, rec := start(t, manifest(), 1)
	if got, want := dated(get(t, e, "GET", "/reports/q4.txt")), asServer(e, "404 Not Found", "", "", false); got != want {
		t.Fatalf("response\n got %q\nwant %q", got, want)
	}
	ev := rec.next(t)
	if ev.Placement != nil || ev.Outcome != "missing" || ev.Action != "GET" {
		t.Fatalf("event %+v", ev)
	}
	raw, _ := json.Marshal(ev)
	if !strings.Contains(string(raw), `"placement":null`) {
		t.Fatalf("json %s", raw)
	}
}

func TestPostIs405NoEvent(t *testing.T) {
	e, rec := start(t, manifest(), 1)
	want := asServer(e, "405 Method Not Allowed", "Allow: GET, HEAD\r\n", "", false)
	if got := dated(get(t, e, "POST", "/reports/q3.txt")); got != want {
		t.Fatalf("response\n got %q\nwant %q", got, want)
	}
	get(t, e, "GET", "/reports/q3.txt")
	if ev := rec.next(t); ev.Action != "GET" {
		t.Fatalf("first event %+v; POST must not emit", ev)
	}
	if n := rec.count(); n != 1 {
		t.Fatalf("%d events, want 1", n)
	}
}

func TestExpiredIs410(t *testing.T) {
	m := manifest()
	past := time.Now().Add(-time.Hour)
	m.Placements[0].Expires = &past
	e, rec := start(t, m, 1)
	if got, want := dated(get(t, e, "GET", "/reports/q3.txt")), asServer(e, "410 Gone", "", "", false); got != want {
		t.Fatalf("response\n got %q\nwant %q", got, want)
	}
	if ev := rec.next(t); ev.Outcome != "expired" || placementID(ev) != "p1" {
		t.Fatalf("event %+v", ev)
	}
}

func TestNotYetValidIsInactive(t *testing.T) {
	m := manifest()
	future := time.Now().Add(time.Hour)
	m.Placements[0].ValidFrom = &future
	e, rec := start(t, m, 1)
	if got, want := dated(get(t, e, "GET", "/reports/q3.txt")), asServer(e, "404 Not Found", "", "", false); got != want {
		t.Fatalf("response\n got %q\nwant %q", got, want)
	}
	if ev := rec.next(t); ev.Outcome != "inactive" || placementID(ev) != "p1" {
		t.Fatalf("event %+v", ev)
	}
}

func TestTokenDigestPath(t *testing.T) {
	m := manifest()
	sum := sha256.Sum256([]byte("abc123"))
	m.Placements[0].Path = "/share/"
	m.Placements[0].TokenDigest = hex.EncodeToString(sum[:])
	e, rec := start(t, m, 1)
	cases := []struct{ target, outcome, placement string }{
		{"/share/abc123", "served", "p1"},
		{"/share/abc123?x=1", "served", "p1"},
		{"/share/wrong", "missing", "<nil>"},
		{"/share/", "missing", "<nil>"},
		{"/share", "missing", "<nil>"},
	}
	for _, c := range cases {
		get(t, e, "GET", c.target)
		if ev := rec.next(t); ev.Outcome != c.outcome || placementID(ev) != c.placement {
			t.Fatalf("%s: event %+v", c.target, ev)
		}
	}
}

func TestTCPBannerEmitsTwoEvents(t *testing.T) {
	e, rec := start(t, manifest(), 3)
	if got := exchange(t, e.addr("ban"), ""); got != banner {
		t.Fatalf("banner %q", got)
	}
	first, second := rec.next(t), rec.next(t)
	if first.Action != "connect" || first.Outcome != "accepted" || first.Listener != "ban" || first.Placement != nil || first.Revision != 3 {
		t.Fatalf("first %+v", first)
	}
	if second.Action != "banner" || second.Outcome != "written" || second.Placement != nil {
		t.Fatalf("second %+v", second)
	}
}

func TestTCPWithoutBannerEmitsOneEvent(t *testing.T) {
	m := manifest()
	m.Listeners[1].Banner = ""
	e, rec := start(t, m, 1)
	if got := exchange(t, e.addr("ban"), ""); got != "" {
		t.Fatalf("got %q", got)
	}
	if ev := rec.next(t); ev.Action != "connect" {
		t.Fatalf("event %+v", ev)
	}
	get(t, e, "GET", "/x")
	rec.next(t)
	if n := rec.count(); n != 2 {
		t.Fatalf("%d events, want 2", n)
	}
}

func TestOversizedHeaderClosedNoEvent(t *testing.T) {
	e, rec := start(t, manifest(), 1)
	c, err := net.Dial("tcp", e.addr("web"))
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(6 * time.Second))
	io.WriteString(c, "GET /reports/q3.txt HTTP/1.1\r\nX-Pad: "+strings.Repeat("a", 9000)+"\r\n\r\n")
	out, _ := io.ReadAll(c)
	c.Close()
	if strings.Contains(string(out), "HTTP/") {
		t.Fatalf("oversized request answered: %q", out)
	}
	get(t, e, "GET", "/reports/q3.txt")
	if ev := rec.next(t); ev.Outcome != "served" {
		t.Fatalf("event %+v", ev)
	}
	if n := rec.count(); n != 1 {
		t.Fatalf("%d events, want 1", n)
	}
}

func TestMalformedRequestsNoEvent(t *testing.T) {
	e, rec := start(t, manifest(), 1)
	for _, raw := range []string{
		"GET /reports/q3.txt\r\n\r\n",
		"GET /reports/q3.txt HTTP/1.1 extra\r\n\r\n",
		"GET /r\xe9ports HTTP/1.1\r\n\r\n",
		"\r\n\r\n",
	} {
		if got := exchange(t, e.addr("web"), raw); dated(got) != asServer(e, "400 Bad Request", "", "", false) {
			t.Fatalf("%q answered %q", raw, got)
		}
	}
	// A body on GET is ignored; the request is still served and recorded.
	exchange(t, e.addr("web"), "GET /reports/q3.txt HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello")
	if ev := rec.next(t); ev.Outcome != "served" {
		t.Fatalf("event %+v", ev)
	}
	if n := rec.count(); n != 1 {
		t.Fatalf("%d events, want 1", n)
	}
}

func TestSlowClientTimesOut(t *testing.T) {
	e, rec := start(t, manifest(), 1)
	for _, raw := range []string{"", "GET /reports/q3.txt HTTP/1.1\r\n"} {
		began := time.Now()
		if got := exchange(t, e.addr("web"), raw); got != "" {
			t.Fatalf("slow client answered %q", got)
		}
		if took := time.Since(began); took > 4500*time.Millisecond {
			t.Fatalf("slow client held for %v", took)
		}
	}
	get(t, e, "GET", "/reports/q3.txt")
	if ev := rec.next(t); ev.Outcome != "served" {
		t.Fatalf("event %+v", ev)
	}
	if n := rec.count(); n != 1 {
		t.Fatalf("%d events, want 1", n)
	}
}

func TestConnectionCapClosesExcessWithoutEvent(t *testing.T) {
	// Idle connections must hold their slots however slow the runner is.
	e, rec := start(t, manifest(), 1, func(e *Engine) { e.headTimeout = time.Minute })
	var idle []net.Conn
	defer func() {
		for _, c := range idle {
			c.Close()
		}
	}()
	for range maxConns {
		c, err := net.Dial("tcp", e.addr("web"))
		if err != nil {
			t.Fatal(err)
		}
		idle = append(idle, c)
	}
	// Every slot is held, so the next connection is closed unanswered.
	if got := exchange(t, e.addr("web"), "GET /reports/q3.txt HTTP/1.1\r\n\r\n"); got != "" {
		t.Fatalf("excess connection answered %q", got)
	}
	for _, c := range idle {
		c.Close()
	}
	idle = nil
	deadline := time.Now().Add(5 * time.Second)
	for {
		if get(t, e, "GET", "/reports/q3.txt") != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("engine did not recover after slots were released")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if ev := rec.next(t); ev.Outcome != "served" {
		t.Fatalf("event %+v", ev)
	}
	if n := rec.count(); n != 1 {
		t.Fatalf("%d events, want 1", n)
	}
}

// settle polls until the goroutine count is at most limit.
func settle(limit int) int {
	deadline := time.Now().Add(10 * time.Second)
	for {
		n := runtime.NumGoroutine()
		if n <= limit || time.Now().After(deadline) {
			return n
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// steady returns the goroutine count once it stops changing.
func steady() int {
	n := runtime.NumGoroutine()
	for range 40 {
		time.Sleep(50 * time.Millisecond)
		m := runtime.NumGoroutine()
		if m == n {
			return n
		}
		n = m
	}
	return n
}

func TestManyConnectionsDoNotLeakGoroutines(t *testing.T) {
	baseline := steady()
	rec := newRecorder()
	e := New("127.0.0.1", rec.sink)
	e.anyPort = true
	t.Cleanup(e.Close)
	e.Reconcile(manifest(), 1)
	running := steady()

	conns := make([]net.Conn, 0, 1000)
	for range 1000 {
		c, err := net.DialTimeout("tcp", e.addr("web"), 2*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", len(conns), err)
		}
		conns = append(conns, c)
	}
	for _, c := range conns {
		c.Close()
	}
	if n := settle(running); n > running {
		t.Fatalf("goroutines %d after closing clients, want <= %d", n, running)
	}
	if got := get(t, e, "GET", "/reports/q3.txt"); !strings.HasPrefix(got, "HTTP/1.1 200 OK") {
		t.Fatalf("engine stopped serving: %q", got)
	}
	e.Close()
	e.Close()
	if n := settle(baseline); n > baseline {
		t.Fatalf("goroutines %d after Close, want <= %d", n, baseline)
	}
}

func TestReconcilePortChangeRestarts(t *testing.T) {
	e, rec := start(t, manifest(), 1)
	oldAddr := e.addr("web")
	port := freePort(t)
	m := manifest()
	m.Listeners[0].Port = intPtr(port)
	st := e.Reconcile(m, 2)["web"]
	if !st.Ready || st.Actual == nil || *st.Actual != 2 || st.Port == nil || *st.Port != port || st.Reason != "" {
		t.Fatalf("state %+v", st)
	}
	if !refused(oldAddr) {
		t.Fatalf("old address %s still accepting", oldAddr)
	}
	newAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if e.addr("web") != newAddr {
		t.Fatalf("addr %s, want %s", e.addr("web"), newAddr)
	}
	exchange(t, newAddr, "GET /reports/q3.txt HTTP/1.1\r\n\r\n")
	if ev := rec.next(t); ev.Revision != 2 || ev.Outcome != "served" {
		t.Fatalf("event %+v", ev)
	}
}

func TestReconcileSamePortKeepsSocketAndUpdatesPlan(t *testing.T) {
	e, rec := start(t, manifest(), 1)
	addr := e.addr("web")
	m := manifest()
	m.Placements[0].Path = "/moved.txt"
	m.Listeners[1].Banner = "220 ready\r\n"
	if st := e.Reconcile(m, 5)["web"]; !st.Ready || *st.Actual != 5 {
		t.Fatalf("state %+v", st)
	}
	if e.addr("web") != addr {
		t.Fatal("listener restarted although its port did not change")
	}
	get(t, e, "GET", "/moved.txt")
	if ev := rec.next(t); ev.Revision != 5 || ev.Outcome != "served" {
		t.Fatalf("event %+v", ev)
	}
	if got := exchange(t, e.addr("ban"), ""); got != "220 ready\r\n" {
		t.Fatalf("banner %q", got)
	}
}

func TestReconcileStopsRemovedListeners(t *testing.T) {
	e, _ := start(t, manifest(), 1)
	web, ban := e.addr("web"), e.addr("ban")
	m := manifest()
	m.Listeners = m.Listeners[:1]
	states := e.Reconcile(m, 2)
	if _, ok := states["ban"]; ok || len(states) != 1 {
		t.Fatalf("states %+v", states)
	}
	if !refused(ban) {
		t.Fatal("removed listener still accepting")
	}
	if states := e.Reconcile(nil, 3); len(states) != 0 {
		t.Fatalf("nil manifest states %+v", states)
	}
	if !refused(web) {
		t.Fatal("nil manifest left a listener accepting")
	}
	if len(e.Reached()) != 0 {
		t.Fatalf("reached %v", e.Reached())
	}
}

func TestBindFailureReportedNotFatal(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	busyPort := busy.Addr().(*net.TCPAddr).Port

	e := New("127.0.0.1", newRecorder().sink)
	t.Cleanup(e.Close)
	m := manifest()
	m.Listeners[0].Port = intPtr(busyPort)
	m.Listeners[1].Port = intPtr(freePort(t))
	states := e.Reconcile(m, 1)
	want := wire.State{Ready: false, Reason: "Bind or TLS setup failed"}
	if st := states["web"]; st != want {
		t.Fatalf("web %+v", st)
	}
	if !states["ban"].Ready {
		t.Fatalf("ban %+v", states["ban"])
	}

	// A failed move keeps the listener serving its previous revision and port.
	good := freePort(t)
	m.Listeners[0].Port = intPtr(good)
	if st := e.Reconcile(m, 2)["web"]; !st.Ready {
		t.Fatalf("web %+v", st)
	}
	m.Listeners[0].Port = intPtr(busyPort)
	st := e.Reconcile(m, 3)["web"]
	if st.Ready || st.Actual == nil || *st.Actual != 2 || st.Port == nil || *st.Port != good || st.Reason != "Bind or TLS setup failed" {
		t.Fatalf("web %+v", st)
	}
	if got := exchange(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(good)), "GET /reports/q3.txt HTTP/1.1\r\n\r\n"); !strings.HasPrefix(got, "HTTP/1.1 200 OK") {
		t.Fatalf("previous listener stopped: %q", got)
	}

	// Ports outside the valid range are refused without binding a random port.
	for _, port := range []int{0, -1, 65536} {
		m.Listeners[1].Port = intPtr(port)
		if st := e.Reconcile(m, 4)["ban"]; st.Ready || st.Reason == "" {
			t.Fatalf("port %d: %+v", port, st)
		}
	}
}

func TestUnsupportedProtocolNotServed(t *testing.T) {
	e := New("127.0.0.1", newRecorder().sink)
	e.anyPort = true
	t.Cleanup(e.Close)
	m := manifest()
	m.Listeners = append(m.Listeners,
		wire.Listener{ID: "tls", Protocol: "gemini", Port: intPtr(0)},
		wire.Listener{ID: "odd", Protocol: "gopher", Port: intPtr(0)})
	states := e.Reconcile(m, 1)
	for _, id := range []string{"tls", "odd"} {
		st := states[id]
		if st.Ready || st.Actual != nil || st.Port != nil || st.Reason == "" || len(st.Reason) > 80 {
			t.Fatalf("%s: %+v", id, st)
		}
		if e.addr(id) != "" {
			t.Fatalf("%s is being served", id)
		}
	}
	if !states["web"].Ready || !states["ban"].Ready {
		t.Fatalf("states %+v", states)
	}
}

func TestCloseIsIdempotentAndStopsServing(t *testing.T) {
	e, _ := start(t, manifest(), 1)
	addr := e.addr("web")
	idle, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	began := time.Now()
	e.Close()
	if took := time.Since(began); took > time.Second {
		t.Fatalf("Close took %v with an idle client", took)
	}
	e.Close()
	if !refused(addr) {
		t.Fatal("closed engine still accepting")
	}
	if st := e.Reconcile(manifest(), 2)["web"]; st.Ready {
		t.Fatalf("closed engine reported ready: %+v", st)
	}
}

// waitReached polls until the listener has accepted a connection.
func waitReached(t *testing.T, e *Engine, id string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := e.Reached()[id]; ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never accepted the connection", id)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRemovalCutsAcceptedConnections(t *testing.T) {
	for _, next := range []func(*Engine) map[string]wire.State{
		func(e *Engine) map[string]wire.State { return e.Reconcile(nil, 2) },
		func(e *Engine) map[string]wire.State {
			m := manifest()
			m.Listeners[0].Port = intPtr(freePort(t))
			return e.Reconcile(m, 2)
		},
	} {
		e, rec := start(t, manifest(), 1, func(e *Engine) { e.headTimeout = time.Minute })
		c, err := net.Dial("tcp", e.addr("web"))
		if err != nil {
			t.Fatal(err)
		}
		waitReached(t, e, "web")
		next(e)
		after := rec.count()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, "GET /reports/q3.txt HTTP/1.1\r\n\r\n")
		out, _ := io.ReadAll(c)
		c.Close()
		if len(out) != 0 {
			t.Fatalf("stopped listener answered %q", out)
		}
		if after != 0 || rec.count() != 0 {
			t.Fatalf("events after stop: %d then %d", after, rec.count())
		}
	}
}

func TestDuplicatePortResolvedInManifestOrder(t *testing.T) {
	port := freePort(t)
	for range 10 {
		e := New("127.0.0.1", newRecorder().sink)
		t.Cleanup(e.Close)
		m := manifest()
		m.Listeners[0].Port = intPtr(port)
		m.Listeners[1].Port = intPtr(port)
		states := e.Reconcile(m, 1)
		if !states["web"].Ready || states["ban"].Ready {
			t.Fatalf("states %+v; the first listener in the manifest must win", states)
		}
		e.Close()
	}
}

func TestDuplicateIDLastDefinitionWins(t *testing.T) {
	m := manifest()
	m.Listeners = append(m.Listeners, wire.Listener{ID: "ban", Protocol: "tcp", Port: intPtr(0), Banner: "last\r\n"})
	e, _ := start(t, m, 1)
	if got := exchange(t, e.addr("ban"), ""); got != "last\r\n" {
		t.Fatalf("banner %q", got)
	}
}

func TestHandlerPanicIsLoggedWithoutRequestBytes(t *testing.T) {
	var logged strings.Builder
	var logMu sync.Mutex
	log.SetOutput(writerFunc(func(p []byte) (int, error) {
		logMu.Lock()
		defer logMu.Unlock()
		return logged.Write(p)
	}))
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	e := New("127.0.0.1", func(ev wire.Event) { panic("sink failed for " + *ev.Placement) })
	e.anyPort = true
	t.Cleanup(e.Close)
	e.Reconcile(manifest(), 1)
	exchange(t, e.addr("web"), "GET /reports/q3.txt HTTP/1.1\r\n\r\n")
	e.Close() // waits for the handler, so the log line is written
	logMu.Lock()
	out := logged.String()
	logMu.Unlock()
	if !strings.Contains(out, "listener web") || !strings.Contains(out, "panicked") {
		t.Fatalf("log %q", out)
	}
	if strings.Contains(out, "q3") || strings.Contains(out, "p1") {
		t.Fatalf("log leaks request data: %q", out)
	}
	// The engine survived: a fresh one on the same process still serves.
	e2, _ := start(t, manifest(), 1)
	if got := get(t, e2, "GET", "/reports/q3.txt"); !strings.HasPrefix(got, "HTTP/1.1 200 OK") {
		t.Fatalf("got %q", got)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestFileListenerIsLeftToTheDecoyManager(t *testing.T) {
	e := New("127.0.0.1", newRecorder().sink)
	e.anyPort = true
	t.Cleanup(e.Close)
	m := manifest()
	m.Listeners = append(m.Listeners, wire.Listener{ID: "endpoint", Protocol: FileProtocol})
	states := e.Reconcile(m, 1)
	if _, ok := states["endpoint"]; ok || e.addr("endpoint") != "" {
		t.Fatalf("file listener handled by the engine: %+v", states)
	}
	if !states["web"].Ready || !states["ban"].Ready {
		t.Fatalf("states %+v", states)
	}
}
