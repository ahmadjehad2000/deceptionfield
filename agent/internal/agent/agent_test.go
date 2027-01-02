package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	_ "unsafe" // go:linkname

	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
	"github.com/deceptionfield/deceptionfield/agent/internal/pcap"
	"github.com/deceptionfield/deceptionfield/agent/internal/reach"
	"github.com/deceptionfield/deceptionfield/agent/internal/spool"
	"github.com/deceptionfield/deceptionfield/agent/internal/state"
	"github.com/deceptionfield/deceptionfield/agent/internal/update"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

const credential = "cred-0123456789-secret"

// releaseKeys are the keys built into the update package. These tests sign with
// one of their own; the package offers no way to change them, on purpose.
//
//go:linkname releaseKeys github.com/deceptionfield/deceptionfield/agent/internal/update.releaseKeys
var releaseKeys string

func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)                                                       // the loop logs every failed sync
	update.CheckBinary = func(context.Context, string, string) error { return nil } // test binaries are text
	os.Exit(m.Run())
}

// manager is a fake /wire/ endpoint whose answers the test can change.
type manager struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	manifest *wire.Manifest
	status   int    // sync status; 0 means 200
	receipt  string // "echo" or "reverse"
	syncs    int
	reports  []map[string]any
	events   []wire.Event
	batches  int

	detail      int  // the detail version the sync answer names; 0 is a manager from before it
	health      bool // whether the sync answer says it takes the health block
	pcap        *wire.PacketCapture
	captures    []wire.CaptureUpload
	poison      string // events refuses (422) any batch holding this id
	poisonAlone int    // times the poison id was sent on its own
	updates     bool   // whether the sync answer says it takes the update block
	offer       *wire.AgentUpdate
	sums, sig   []byte // the signed list beside it
	binary      []byte // served at /agent/download/<offer name>
	takes       bool   // whether the answer says it takes every optional block
	old         bool   // an older manager: refuses (422) a report with any of them
}

func newManager(t *testing.T, m *wire.Manifest) *manager {
	f := &manager{t: t, manifest: m, receipt: "echo"}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *manager) serve(w http.ResponseWriter, r *http.Request) {
	if f.download(w, r) {
		return
	}
	raw, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/wire/enroll/" {
		var body map[string]any
		json.Unmarshal(raw, &body)
		if body["token"] != "good-token" {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(201)
		w.Write([]byte(`{"credential":"` + credential + `","sensor":"host-1","site":"hq"}`))
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+credential {
		f.t.Errorf("bad authorization on %s", r.URL.Path)
		w.WriteHeader(403)
		return
	}
	switch r.URL.Path {
	case "/wire/sync/":
		f.syncs++
		var rep map[string]any
		json.Unmarshal(raw, &rep)
		f.reports = append(f.reports, rep)
		if f.status != 0 {
			w.WriteHeader(f.status)
			return
		}
		rev := 7
		if f.old {
			for _, block := range []string{"health", "update", "persona", "service", "identities", "limits"} {
				if _, sent := rep[block]; sent {
					w.WriteHeader(422)
					return
				}
			}
		}
		if f.takes {
			json.NewEncoder(w).Encode(wire.Desired{Manifest: f.manifest, Revision: &rev, Health: true, Updates: true, Service: true,
				Identities: true, Limits: true, Persona: &wire.PersonaSeed{Seed: "s", Domain: "D"}})
			return
		}
		json.NewEncoder(w).Encode(wire.Desired{Manifest: f.manifest, Revision: &rev, Detail: f.detail, Health: f.health,
			PacketCapture: f.pcap, Updates: f.updates, AgentUpdate: f.offer})
	case "/wire/captures/":
		var up wire.CaptureUpload
		json.Unmarshal(raw, &up)
		f.captures = append(f.captures, up)
		w.Write([]byte(`{"stored":true}`))
	case "/wire/events/":
		var body struct{ Events []wire.Event }
		json.Unmarshal(raw, &body)
		f.batches++
		ids := []string{}
		for _, ev := range body.Events {
			ids = append(ids, ev.ID)
		}
		if f.poison != "" && slices.Contains(ids, f.poison) {
			if len(ids) == 1 {
				f.poisonAlone++
			}
			w.WriteHeader(422)
			return
		}
		f.events = append(f.events, body.Events...)
		if f.receipt == "reverse" {
			for i, j := 0, len(ids)-1; i < j; i, j = i+1, j-1 {
				ids[i], ids[j] = ids[j], ids[i]
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"accepted": ids})
	default:
		w.WriteHeader(404)
	}
}

func (f *manager) download(w http.ResponseWriter, r *http.Request) bool {
	f.mu.Lock()
	list := map[string][]byte{"/agent/download/SHA256SUMS": f.sums, "/agent/download/SHA256SUMS.sig": f.sig}[r.URL.Path]
	f.mu.Unlock()
	if list != nil {
		w.Write(list)
		return true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.offer == nil || r.URL.Path != "/agent/download/"+f.offer.Name {
		return false
	}
	w.Write(f.binary)
	return true
}

func (f *manager) set(fn func(f *manager)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *manager) get(fn func(f *manager)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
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

func webManifest(port int) *wire.Manifest {
	return &wire.Manifest{
		SchemaVersion: 1, Site: "hq", Sensor: "host-1", Assets: map[string]string{},
		Listeners:  []wire.Listener{{ID: "web", Protocol: "http", Port: &port}},
		Placements: []wire.Placement{},
	}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func listening(port int) bool {
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 200*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func hit(t *testing.T, port int) {
	t.Helper()
	hitAt(t, "127.0.0.1", port)
}

// hitAt fetches the decoy at host.
func hitAt(t *testing.T, host string, port int) {
	t.Helper()
	res, err := http.Get("http://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/finance/q3")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
}

// fast is a loop with short intervals so the suite stays quick.
func fast() *loop {
	l := defaults()
	l.interval = 20 * time.Millisecond
	l.rejected = 20 * time.Millisecond
	l.backoffMin = 20 * time.Millisecond
	l.backoffMax = 80 * time.Millisecond
	return l
}

type rig struct {
	dir    string
	spool  *spool.Spool
	engine *listener.Engine
	cancel context.CancelFunc
	done   chan error
}

// enrolled writes agent.json and the credential for a manager at url.
func enrolled(t *testing.T, url string) string {
	t.Helper()
	return enrolledOn(t, url, "127.0.0.1")
}

// enrolledOn is enrolled with the decoys bound to bind.
func enrolledOn(t *testing.T, url, bind string) string {
	t.Helper()
	dir := t.TempDir()
	if err := state.Save(state.Config{Manager: url, Bind: bind, Dir: dir}); err != nil {
		t.Fatal(err)
	}
	if err := state.SaveCredential(dir, credential); err != nil {
		t.Fatal(err)
	}
	return dir
}

// start runs the agent loop on dir until the test ends or stop is called.
func start(t *testing.T, dir string, l *loop) *rig {
	t.Helper()
	cfg, err := state.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := spool.Open(filepath.Join(dir, "spool"), DefaultCapacity)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{dir: dir, spool: sp, engine: listener.New(cfg.Bind, Sink(sp)), done: make(chan error, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() { r.done <- l.run(ctx, cfg, wire.NewClient(cfg.Manager, nil), r.engine, sp) }()
	t.Cleanup(r.stop)
	return r
}

func (r *rig) stop() {
	if r.cancel == nil {
		return
	}
	r.cancel()
	<-r.done
	r.cancel = nil
	r.engine.Close()
	r.spool.Close()
}

func TestEnrollWritesFilesAndHidesCredential(t *testing.T) {
	f := newManager(t, nil)
	dir := filepath.Join(t.TempDir(), "agent")
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(io.Discard) })
	var out bytes.Buffer
	err := Enroll(context.Background(), wire.NewClient(f.srv.URL, nil), Enrolment{
		Dir: dir, Manager: f.srv.URL, Bind: "0.0.0.0", Token: "good-token", Hostname: "host-1",
	}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "host-1") {
		t.Errorf("output %q does not name the sensor", out.String())
	}
	cfg, err := state.Load(dir)
	if err != nil || cfg.Manager != f.srv.URL || cfg.Bind != "0.0.0.0" {
		t.Fatalf("config %+v %v", cfg, err)
	}
	if got, err := state.LoadCredential(dir); err != nil || got != credential {
		t.Fatalf("credential %q %v", got, err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "agent.json"))
	for name, text := range map[string]string{"output": out.String(), "log": logs.String(), "agent.json": string(raw)} {
		if strings.Contains(text, credential) || strings.Contains(text, "good-token") {
			t.Errorf("%s leaks a secret: %q", name, text)
		}
	}
}

func TestEnrollRefusesTwice(t *testing.T) {
	f := newManager(t, nil)
	dir := t.TempDir()
	e := Enrolment{Dir: dir, Manager: f.srv.URL, Bind: "0.0.0.0", Token: "good-token", Hostname: "host-1"}
	cl := wire.NewClient(f.srv.URL, nil)
	if err := Enroll(context.Background(), cl, e, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := state.SaveDesired(dir, wire.Desired{Manifest: webManifest(1)}); err != nil {
		t.Fatal(err)
	}
	if err := Enroll(context.Background(), cl, e, io.Discard); !errors.Is(err, ErrEnrolled) {
		t.Fatalf("second enrol: %v", err)
	}
	sp, err := spool.Open(filepath.Join(dir, "spool"), DefaultCapacity)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"old-1", "old-2"} {
		sp.Append(wire.Event{Version: 1, ID: id, Revision: 3, Observed: time.Now().UTC(), Listener: "web", Action: "GET", Outcome: "missing"})
	}
	sp.Close()

	// A forced enrol with a rejected token leaves the spool where it was.
	e.Force, e.Token = true, "bad"
	if err := Enroll(context.Background(), cl, e, io.Discard); !errors.Is(err, wire.ErrRejected) {
		t.Fatalf("forced enrol with bad token: %v", err)
	}
	if aside, _ := filepath.Glob(filepath.Join(dir, "spool.replaced-*")); len(aside) != 0 {
		t.Fatalf("rejected enrol moved the spool: %v", aside)
	}

	e.Token = "good-token"
	var out bytes.Buffer
	if err := Enroll(context.Background(), cl, e, &out); err != nil {
		t.Fatalf("forced enrol: %v", err)
	}
	if _, ok, _ := state.LoadDesired(dir); ok {
		t.Error("forced enrol kept the previous sensor's plan")
	}
	if !strings.Contains(out.String(), "set aside 2 queued events") {
		t.Errorf("output %q does not report the set-aside events", out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "spool")); !os.IsNotExist(err) {
		t.Errorf("previous spool still in place: %v", err)
	}
	aside, _ := filepath.Glob(filepath.Join(dir, "spool.replaced-*"))
	if len(aside) != 1 {
		t.Fatalf("set-aside spools %v", aside)
	}
	old, err := spool.Open(aside[0], DefaultCapacity)
	if err != nil {
		t.Fatal(err)
	}
	if n := old.Report().Backlog; n != 2 {
		t.Errorf("set-aside spool holds %d events, want 2", n)
	}
	old.Close()
	// A rejected token leaves the directory as it was.
	fresh := t.TempDir()
	e = Enrolment{Dir: fresh, Manager: f.srv.URL, Bind: "0.0.0.0", Token: "bad", Hostname: "host-1"}
	if err := Enroll(context.Background(), cl, e, io.Discard); !errors.Is(err, wire.ErrRejected) {
		t.Fatalf("bad token: %v", err)
	}
	if entries, _ := os.ReadDir(fresh); len(entries) != 0 {
		t.Errorf("rejected enrol wrote %d files", len(entries))
	}
}

func TestRunServesPlanAndShipsEvent(t *testing.T) {
	port := freePort(t)
	f := newManager(t, webManifest(port))
	r := start(t, enrolled(t, f.srv.URL), fast())
	eventually(t, "listener", func() bool { return listening(port) })
	hit(t, port)
	eventually(t, "event shipped", func() bool {
		var n int
		f.get(func(f *manager) {
			for _, ev := range f.events {
				if ev.Listener == "web" && ev.Action == "GET" {
					n++
				}
			}
		})
		return n > 0 && r.spool.Report().Backlog == 0
	})
	if _, ok, err := state.LoadDesired(r.dir); !ok || err != nil {
		t.Fatalf("plan not cached: %v", err)
	}
	var rep map[string]any
	eventually(t, "report with listener state", func() bool {
		f.get(func(f *manager) { rep = f.reports[len(f.reports)-1] })
		_, ok := rep["listeners"].(map[string]any)["web"]
		return ok
	})
	agent := rep["agent"].(map[string]any)
	if rep["contract"] != float64(1) || agent["mode"] != "network" || agent["version"] != Version {
		t.Errorf("report %v", rep)
	}
	want, _ := json.Marshal(append(capabilities(), reach.Capability))
	if caps, _ := json.Marshal(agent["capabilities"]); string(caps) != string(want) || !strings.Contains(string(caps), `"http","https","tcp-banner","file-decoy","tarpit","trail","identities","identity-os","smb"`) {
		t.Errorf("capabilities %s", caps)
	}
	if _, ok := rep["reached"].(map[string]any)["web"]; !ok {
		t.Errorf("reached %v", rep["reached"])
	}
	for _, k := range []string{"backlog", "stored", "ack", "loss", "gaps"} {
		if _, ok := rep[k]; !ok {
			t.Errorf("report lacks spool stat %q: %v", k, rep)
		}
	}
	if _, ok := rep["backlog"].(float64); !ok {
		t.Errorf("backlog %v", rep["backlog"])
	}
}

// An older manager forbids keys it does not know: it must get neither an
// event's detail nor a refused method, and lose no hit for it.
func TestDetailGoesOnlyToAManagerThatTakesIt(t *testing.T) {
	port := freePort(t)
	f := newManager(t, webManifest(port))
	r := start(t, enrolled(t, f.srv.URL), fast())
	eventually(t, "listener", func() bool { return listening(port) })
	post := func() {
		res, err := http.Post("http://127.0.0.1:"+strconv.Itoa(port)+"/login", "application/x-www-form-urlencoded",
			strings.NewReader("user=kim&password=hunter2"))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
	}
	shipped := func(n int) []wire.Event {
		var got []wire.Event
		eventually(t, "events shipped", func() bool {
			f.get(func(f *manager) { got = slices.Clone(f.events) })
			return len(got) >= n && r.spool.Report().Backlog == 0
		})
		return got
	}
	post()
	hit(t, port)
	old := shipped(1)
	if len(old) != 1 || old[0].Action != "GET" || old[0].Detail != nil {
		t.Fatalf("an older manager was sent %+v", old)
	}
	f.set(func(f *manager) { f.detail = 1 })
	eventually(t, "the agent hears that detail is taken", func() bool {
		post()
		var n int
		f.get(func(f *manager) { n = len(f.events) })
		return n > 1 || r.spool.Report().Backlog > 0
	})
	hit(t, port)
	var refused, served *wire.Event
	eventually(t, "both kinds shipped with their detail", func() bool {
		for _, ev := range shipped(3)[1:] {
			switch ev.Action {
			case "POST":
				refused = &ev
			case "GET":
				served = &ev
			}
		}
		return refused != nil && served != nil
	})
	if refused.Outcome != "refused" || refused.Detail == nil || refused.Detail.Credential.Username != "kim" ||
		served.Detail == nil || served.Detail.HTTP == nil {
		t.Fatalf("refused %+v served %+v", refused, served)
	}
}

func TestPoisonEventIsIsolatedAndReportedAsLoss(t *testing.T) {
	f := newManager(t, nil)
	f.set(func(f *manager) { f.poison = "p" })
	dir := enrolled(t, f.srv.URL)
	sp, err := spool.Open(filepath.Join(dir, "spool"), DefaultCapacity)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, id := range []string{"a", "p", "b", "c"} {
		if err := sp.Append(wire.Event{Version: 1, ID: id, Revision: 7, Observed: now, Listener: "web", Action: "GET", Outcome: "missing"}); err != nil {
			t.Fatal(err)
		}
	}
	sp.Close()
	r := start(t, dir, fast())
	eventually(t, "others delivered and poison dropped", func() bool { return r.spool.Report().Backlog == 0 })
	var delivered []string
	var alone int
	f.get(func(f *manager) {
		for _, ev := range f.events {
			if ev.ID != "p" {
				delivered = append(delivered, ev.ID)
			}
		}
		alone = f.poisonAlone
	})
	if strings.Join(delivered, ",") != "a,b,c" {
		t.Errorf("delivered %v, want a,b,c", delivered)
	}
	if alone != poisonStrikes {
		t.Errorf("poison sent alone %d times, want %d", alone, poisonStrikes)
	}
	st := r.spool.Report()
	if st.Loss == nil || st.Loss.Count != 1 || len(st.Gaps) != 1 || st.Ack == nil {
		t.Fatalf("stats %+v", st)
	}
	eventually(t, "loss reported", func() bool {
		var rep map[string]any
		f.get(func(f *manager) { rep = f.reports[len(f.reports)-1] })
		loss, _ := rep["loss"].(map[string]any)
		gaps, _ := rep["gaps"].([]any)
		return loss != nil && loss["count"] == float64(1) && len(gaps) == 1
	})
}

func TestManifestWithoutRevisionIsNotServed(t *testing.T) {
	m := webManifest(1)
	if got, rev := plan(wire.Desired{Manifest: m}); got != nil || rev != 0 {
		t.Errorf("plan without revision = %v, %d", got, rev)
	}
	rev := 4
	if got, r := plan(wire.Desired{Manifest: m, Revision: &rev}); got != m || r != 4 {
		t.Errorf("plan = %v, %d", got, r)
	}
}

func TestMismatchedReceiptKeepsEvents(t *testing.T) {
	f := newManager(t, nil)
	f.set(func(f *manager) { f.receipt = "reverse" })
	dir := enrolled(t, f.srv.URL)
	sp, err := spool.Open(filepath.Join(dir, "spool"), DefaultCapacity)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, id := range []string{"a", "b"} {
		if err := sp.Append(wire.Event{Version: 1, ID: id, Observed: now, Listener: "web", Action: "GET", Outcome: "missing"}); err != nil {
			t.Fatal(err)
		}
	}
	sp.Close()
	r := start(t, dir, fast())
	eventually(t, "retries", func() bool {
		var n int
		f.get(func(f *manager) { n = f.batches })
		return n >= 3
	})
	if n := r.spool.Report().Backlog; n != 2 {
		t.Fatalf("backlog %d after mismatched receipts, want 2", n)
	}
	f.set(func(f *manager) { f.receipt = "echo" })
	eventually(t, "drain", func() bool { return r.spool.Report().Backlog == 0 })
}

func TestManagerDownServesCachedPlan(t *testing.T) {
	port := freePort(t)
	f := newManager(t, webManifest(port))
	dir := enrolled(t, f.srv.URL)
	r := start(t, dir, fast())
	eventually(t, "plan cached", func() bool { _, ok, _ := state.LoadDesired(dir); return ok && listening(port) })
	r.stop()
	f.srv.Close()

	r = start(t, dir, fast())
	eventually(t, "cached plan served", func() bool { return listening(port) })
	hit(t, port)
	eventually(t, "event spooled", func() bool { return r.spool.Report().Backlog > 0 })
	time.Sleep(100 * time.Millisecond) // several failed syncs
	if !listening(port) {
		t.Fatal("stopped serving while the manager is down")
	}
	if _, ok, _ := state.LoadDesired(dir); !ok {
		t.Fatal("cached plan dropped while the manager is down")
	}
}

func TestRejected403StopsServingAndClearsCache(t *testing.T) {
	port := freePort(t)
	f := newManager(t, webManifest(port))
	dir := enrolled(t, f.srv.URL)
	start(t, dir, fast())
	eventually(t, "serving", func() bool { return listening(port) })
	var before int
	f.set(func(f *manager) { f.status = 403; before = f.syncs })
	eventually(t, "stopped and cleared", func() bool {
		_, ok, _ := state.LoadDesired(dir)
		return !ok && !listening(port)
	})
	eventually(t, "keeps retrying", func() bool {
		var n int
		f.get(func(f *manager) { n = f.syncs })
		return n >= before+3
	})
	f.set(func(f *manager) { f.status = 0 })
	eventually(t, "serving again after reinstatement", func() bool { return listening(port) })
}

func TestBackoffBounds(t *testing.T) {
	steps := []time.Duration{5, 10, 20, 40, 60, 60, 60}
	for _, jitter := range []float64{0, 0.5, 0.999999} {
		l := defaults()
		l.jitter = func() float64 { return jitter }
		for i, want := range steps {
			got := l.backoff(i + 1)
			hi := want * time.Second
			if got > hi || got < hi*8/10 {
				t.Errorf("jitter %v failure %d: %v outside [%v, %v]", jitter, i+1, got, hi*8/10, hi)
			}
		}
	}

	// Drive the real loop with an injected sleeper: failures back off, a
	// success returns to the 5 s interval, a 403 retries every 60 s.
	f := newManager(t, nil)
	f.set(func(f *manager) { f.status = 503 })
	l := defaults()
	l.jitter = func() float64 { return 0 }
	var mu sync.Mutex
	var slept []time.Duration
	next := make(chan struct{}, 1)
	l.sleep = func(ctx context.Context, d time.Duration) bool {
		mu.Lock()
		slept = append(slept, d)
		mu.Unlock()
		select {
		case <-ctx.Done():
			return false
		case <-next:
			return true
		}
	}
	start(t, enrolled(t, f.srv.URL), l)
	step := func(fn func(f *manager)) time.Duration {
		t.Helper()
		if fn != nil {
			f.set(fn)
		}
		var n int
		mu.Lock()
		n = len(slept)
		mu.Unlock()
		next <- struct{}{}
		var d time.Duration
		eventually(t, "next sleep", func() bool {
			mu.Lock()
			defer mu.Unlock()
			if len(slept) > n {
				d = slept[n]
				return true
			}
			return false
		})
		return d
	}
	// The first sleep follows the first (failed) sync.
	eventually(t, "first sleep", func() bool { mu.Lock(); defer mu.Unlock(); return len(slept) == 1 })
	mu.Lock()
	got := []time.Duration{slept[0]}
	mu.Unlock()
	for range 6 {
		got = append(got, step(nil))
	}
	for i, want := range steps {
		if got[i] != want*time.Second*8/10 {
			t.Errorf("sleep %d = %v, want %v", i, got[i], want*time.Second*8/10)
		}
	}
	if d := step(func(f *manager) { f.status = 0 }); d != 5*time.Second {
		t.Errorf("after success slept %v, want 5s", d)
	}
	if d := step(func(f *manager) { f.status = 403 }); d != 60*time.Second {
		t.Errorf("after 403 slept %v, want 60s", d)
	}
	if d := step(func(f *manager) { f.status = 422 }); d != 5*time.Second*8/10 {
		t.Errorf("after 422 slept %v, want backoff restart at 4s", d)
	}
}

func TestShipSendsUpToFiveFullBatchesPerCycle(t *testing.T) {
	f := newManager(t, nil)
	dir := enrolled(t, f.srv.URL)
	sp, err := spool.Open(filepath.Join(dir, "spool"), DefaultCapacity)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := range 650 {
		if err := sp.Append(wire.Event{Version: 1, ID: "e" + strconv.Itoa(i), Revision: 7, Observed: now, Listener: "web", Action: "GET", Outcome: "missing"}); err != nil {
			t.Fatal(err)
		}
	}
	sp.Close()
	// The sleeper counts finished cycles and holds the next until released.
	l := fast()
	cycles := make(chan struct{}, 1)
	next := make(chan struct{})
	l.sleep = func(ctx context.Context, d time.Duration) bool {
		cycles <- struct{}{}
		select {
		case <-ctx.Done():
			return false
		case <-next:
			return true
		}
	}
	r := start(t, dir, l)
	cycle := func(want, backlog int) {
		t.Helper()
		select {
		case <-cycles:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for a cycle")
		}
		var n int
		f.get(func(f *manager) { n = f.batches })
		if n != want || r.spool.Report().Backlog != backlog {
			t.Fatalf("after cycle: %d batches, backlog %d; want %d, %d", n, r.spool.Report().Backlog, want, backlog)
		}
	}
	cycle(5, 150) // five full batches, then the cycle ends
	f.set(func(f *manager) { f.receipt = "reverse" })
	next <- struct{}{}
	cycle(6, 150) // a mismatched receipt ends the cycle at once
	f.set(func(f *manager) { f.receipt = "echo" })
	next <- struct{}{}
	cycle(8, 0) // 100, then a short batch of 50 ends it
	next <- struct{}{}
	cycle(8, 0) // nothing left to send

	// A refused batch switches to poison isolation: one batch, then the cycle ends.
	f.set(func(f *manager) { f.poison = "p" })
	for _, id := range []string{"p", "x", "y"} {
		if err := r.spool.Append(wire.Event{Version: 1, ID: id, Revision: 7, Observed: now, Listener: "web", Action: "GET", Outcome: "missing"}); err != nil {
			t.Fatal(err)
		}
	}
	next <- struct{}{}
	cycle(9, 3)
	next <- struct{}{}
	cycle(10, 3) // the head alone, refused: no second batch this cycle
}

func TestRetiredManifestStopsServing(t *testing.T) {
	port := freePort(t)
	f := newManager(t, webManifest(port))
	dir := enrolled(t, f.srv.URL)
	start(t, dir, fast())
	eventually(t, "serving", func() bool { return listening(port) })
	// The manager retires the plan: manifest null, revision still set.
	f.set(func(f *manager) { f.manifest = nil })
	eventually(t, "stopped serving", func() bool { return !listening(port) })
	eventually(t, "retired plan cached", func() bool {
		d, ok, _ := state.LoadDesired(dir)
		return ok && d.Manifest == nil && d.Revision != nil
	})
}

// endpointManifest is webManifest plus a decoy file in the shared folder.
func endpointManifest(port int) *wire.Manifest {
	m := webManifest(port)
	m.Assets = map[string]string{"a1": "Payroll export\n"}
	m.Listeners = append(m.Listeners, wire.Listener{ID: "endpoint", Protocol: "file"})
	m.Placements = []wire.Placement{{ID: "p1", Listener: "endpoint", Asset: "a1", Title: "Payroll",
		Audience: "restricted", Owner: "finance", FileName: "payroll.txt", FileLocation: "shared"}}
	return m
}

func TestRunPlacesDecoyFilesAndReportsThem(t *testing.T) {
	port := freePort(t)
	f := newManager(t, endpointManifest(port))
	dir := enrolled(t, f.srv.URL)
	shared := filepath.Join(t.TempDir(), "share")
	cfg, _ := state.Load(dir)
	cfg.SharedDir = shared
	if err := state.Save(cfg); err != nil {
		t.Fatal(err)
	}
	l := fast()
	l.check = 20 * time.Millisecond
	start(t, dir, l)
	path := filepath.Join(shared, "payroll.txt")
	eventually(t, "decoy placed", func() bool {
		raw, err := os.ReadFile(path)
		return err == nil && string(raw) == "Payroll export\n"
	})
	if _, err := os.Stat(filepath.Join(dir, "files.json")); err != nil {
		t.Fatalf("placed decoy not recorded in the state dir: %v", err)
	}
	var rep map[string]any
	eventually(t, "report with file state", func() bool {
		f.get(func(f *manager) { rep = f.reports[len(f.reports)-1] })
		files, _ := rep["files"].(map[string]any)
		return files != nil && files["p1"] != nil
	})
	if got, _ := json.Marshal(rep["files"]); string(got) != `{"p1":{"reason":"","state":"present"}}` {
		t.Errorf("files %s", got)
	}
	// The open watcher depends on OS and privileges. Only a watching one
	// advertises its read capability.
	watch, _ := rep["watch"].(map[string]any)
	var reads []string
	for _, c := range rep["agent"].(map[string]any)["capabilities"].([]any) {
		if strings.HasPrefix(c.(string), "file-read-") {
			reads = append(reads, c.(string))
		}
	}
	want := map[string]any{"state": "unavailable", "reason": "not supported on this OS"}
	var wantReads []string
	if runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		want["reason"] = "fanotify not permitted (needs root)"
		if os.Geteuid() == 0 {
			want = map[string]any{"state": "watching", "reason": ""}
			wantReads = []string{"file-read-linux"}
		}
	}
	if runtime.GOOS == "darwin" {
		// eslogger starts asynchronously and decides later (root, Full Disk
		// Access, macOS 13); filedecoy's tests pin each outcome. Here only the
		// pairing matters: no read capability unless it is watching.
		want = maps.Clone(watch)
		if watch["state"] == "watching" {
			wantReads = []string{"file-read-macos"}
		} else if watch["state"] != "starting" && watch["state"] != "unavailable" {
			t.Errorf("watch state %v", watch["state"])
		}
	}
	if runtime.GOOS == "windows" {
		// Elevation decides; filedecoy's tests pin which applies.
		want["reason"] = "needs SYSTEM or Administrator"
		if watch["state"] == "watching" {
			want = map[string]any{"state": "watching", "reason": ""}
			wantReads = []string{"file-read-windows"}
		}
	}
	if !maps.Equal(watch, want) || !slices.Equal(reads, wantReads) {
		t.Errorf("watch %v, read capabilities %v", watch, reads)
	}
	// The file listener is no socket: the listener map leaves it out entirely.
	if _, ok := rep["listeners"].(map[string]any)["endpoint"]; ok {
		t.Errorf("listeners %v", rep["listeners"])
	}
	// Drift is checked on its own interval, emitted and restored.
	// A scanner may hold the new file briefly; retry the delete until it goes.
	eventually(t, "decoy deleted", func() bool { return os.Remove(path) == nil })
	eventually(t, "delete shipped", func() bool {
		var n int
		f.get(func(f *manager) {
			for _, ev := range f.events {
				if ev.Listener == "endpoint" && ev.Action == "delete" && ev.Outcome == "drifted" && ev.Peer == "127.0.0.1" {
					n++
				}
			}
		})
		return n == 1
	})
	eventually(t, "decoy restored", func() bool { _, err := os.Lstat(path); return err == nil })
	// Dropping the item deletes the decoy and its state.
	f.set(func(f *manager) { f.manifest = webManifest(port) })
	eventually(t, "decoy removed", func() bool { _, err := os.Lstat(path); return errors.Is(err, os.ErrNotExist) })
	eventually(t, "report without files", func() bool {
		f.get(func(f *manager) { rep = f.reports[len(f.reports)-1] })
		_, files := rep["files"]
		_, watch := rep["watch"]
		return !files && !watch
	})
}

func TestNetworkOnlyReportOmitsFileBlocks(t *testing.T) {
	port := freePort(t)
	f := newManager(t, webManifest(port))
	start(t, enrolled(t, f.srv.URL), fast())
	eventually(t, "a report", func() bool {
		var n int
		f.get(func(f *manager) { n = len(f.reports) })
		return n > 1
	})
	f.get(func(f *manager) {
		for _, rep := range f.reports {
			if _, ok := rep["files"]; ok {
				t.Errorf("files sent: %v", rep)
			}
			if _, ok := rep["watch"]; ok {
				t.Errorf("watch sent: %v", rep)
			}
		}
	})
}

func TestHealthGoesOnlyToAManagerThatTakesIt(t *testing.T) {
	port := freePort(t)
	f := newManager(t, webManifest(port))
	start(t, enrolled(t, f.srv.URL), fast())
	eventually(t, "reports", func() bool {
		var n int
		f.get(func(f *manager) { n = len(f.reports) })
		return n > 1
	})
	f.get(func(f *manager) {
		for _, rep := range f.reports {
			if _, ok := rep["health"]; ok {
				t.Fatalf("health sent to an older manager: %v", rep)
			}
		}
	})
	f.set(func(f *manager) { f.health = true })
	var h map[string]any
	eventually(t, "a health block", func() bool {
		f.get(func(f *manager) {
			if last, ok := f.reports[len(f.reports)-1]["health"].(map[string]any); ok {
				h = last
			}
		})
		return h != nil
	})
	if _, err := time.Parse(time.RFC3339, h["clock"].(string)); err != nil {
		t.Fatalf("clock %v: %v", h["clock"], err)
	}
	if h["goroutines"].(float64) < 1 || h["memory_bytes"].(float64) <= 0 || h["disk_free_bytes"] == nil {
		t.Fatalf("health %v", h)
	}
	if addrs, ok := h["addresses"].([]any); !ok || len(addrs) > maxAddresses {
		t.Fatalf("addresses %v", h["addresses"])
	}
	if c, ok := h["capture"].(map[string]any); !ok || c["state"] != "off" || c["enabled"] != false {
		t.Fatalf("capture block %v", h["capture"])
	}
}

// With packet capture on, a hit on a decoy is followed by one upload of its
// conversation's packets, bound to the hit's event. The hit goes over
// loopback and af_packet captures it. Windows' pktmon records no traffic to
// the host's own addresses, loopback or not (CI run 50917091732: pktmon alone
// recorded 0 packets of a connection to the runner's own address), and a
// hosted runner has no second host to send a hit from; the pktmon backend is
// tested with real traffic in pcap (TestPktmonRecordsRealTraffic). macOS's
// BPF has its own tests in pcap.
func TestPacketCaptureUploadsTheSliceAroundAHit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("af_packet only: pktmon and BPF are tested with real traffic in pcap")
	}
	if _, ok, err := pcap.Probe(); !ok {
		if os.Getenv("DF_REQUIRE_PRIVILEGED") == "1" {
			t.Fatalf("DF_REQUIRE_PRIVILEGED=1, but there is no packet capture here: %v", err)
		}
		t.Skipf("no packet capture here: %v", err)
	}
	host, bind, backend := "127.0.0.1", "127.0.0.1", "af_packet"
	port := freePort(t)
	f := newManager(t, webManifest(port))
	f.set(func(f *manager) {
		f.health = true
		f.pcap = &wire.PacketCapture{Snaplen: 65535, RingMB: 4, BeforeS: 5, AfterS: 1, DailyMB: 10}
	})
	r := start(t, enrolledOn(t, f.srv.URL, bind), fast())
	eventually(t, "listener", func() bool { return listening(port) })
	eventually(t, "capturing", func() bool {
		var state any
		f.get(func(f *manager) {
			if h, ok := f.reports[len(f.reports)-1]["health"].(map[string]any); ok {
				if c, ok := h["capture"].(map[string]any); ok {
					state = c["state"]
				}
			}
		})
		return state == "capturing"
	})
	hitAt(t, host, port)
	// A timeout says what the agent's capture saw.
	wait := 5 * time.Second
	var ups []wire.CaptureUpload
	for deadline := time.Now().Add(wait); ; time.Sleep(50 * time.Millisecond) {
		f.get(func(f *manager) { ups = slices.Clone(f.captures) })
		if len(ups) > 0 {
			break
		}
		if time.Now().After(deadline) {
			var capture any
			var events int
			f.get(func(f *manager) {
				events = len(f.events)
				if h, ok := f.reports[len(f.reports)-1]["health"].(map[string]any); ok {
					capture = h["capture"]
				}
			})
			t.Fatalf("no capture uploaded in %v after a hit on %s:%d (%d events); the agent's capture: %v",
				wait, host, port, events, capture)
		}
	}
	var evs []wire.Event
	f.get(func(f *manager) { evs = slices.Clone(f.events) })
	if ups[0].Event != evs[0].ID || ups[0].Packets < 3 || ups[0].Backend != backend {
		t.Fatalf("upload %+v for events %+v", ups[0], evs)
	}
	zr, err := gzip.NewReader(bytes.NewReader(ups[0].Data))
	if err != nil {
		t.Fatal(err)
	}
	packets, err := pcap.Read(zr)
	if err != nil || len(packets) != ups[0].Packets {
		t.Fatalf("%d packets read back of %d: %v", len(packets), ups[0].Packets, err)
	}
	for _, p := range packets {
		if p.Src.Port() != uint16(port) && p.Dst.Port() != uint16(port) {
			t.Fatalf("a packet of another port was uploaded: %v -> %v", p.Src, p.Dst)
		}
	}
	_ = r
}

func TestForcedEnrolKeepsSharedDir(t *testing.T) {
	f := newManager(t, nil)
	dir := t.TempDir()
	e := Enrolment{Dir: dir, Manager: f.srv.URL, Bind: "0.0.0.0", Token: "good-token", Hostname: "host-1"}
	cl := wire.NewClient(f.srv.URL, nil)
	if err := Enroll(context.Background(), cl, e, io.Discard); err != nil {
		t.Fatal(err)
	}
	cfg, _ := state.Load(dir)
	cfg.SharedDir = filepath.Join(dir, "elsewhere")
	if err := state.Save(cfg); err != nil {
		t.Fatal(err)
	}
	e.Force = true
	if err := Enroll(context.Background(), cl, e, io.Discard); err != nil {
		t.Fatal(err)
	}
	if got, err := state.Load(dir); err != nil || got.SharedDir != cfg.SharedDir {
		t.Fatalf("shared_dir lost: %+v %v", got, err)
	}
}

// A hundred events with full details are more than the manager reads in one
// request: the batch is cut to what fits, and never to nothing.
func TestFitBatchKeepsARequestWithinWhatTheManagerReads(t *testing.T) {
	big := strings.Repeat(`"`, 250)
	ev := wire.Event{Version: 1, ID: "e", Listener: "web", Action: "GET", Outcome: "missing", Detail: &wire.Detail{V: 1, HTTP: &wire.HTTPDetail{
		Headers: map[string]string{"user-agent": big, "referer": big, "via": big, "host": big, "accept-language": big, "x-forwarded-for": big, "content-type": big},
		Path:    &big, BodyExcerpt: big}}}
	batch := make([]wire.Event, batchSize)
	for i := range batch {
		batch[i] = ev
	}
	whole, _ := json.Marshal(batch)
	kept := fitBatch(batch)
	raw, _ := json.Marshal(kept)
	if len(whole) <= 512<<10/2 || len(kept) < 2 || len(kept) >= batchSize || len(raw) > maxBatchBytes {
		t.Fatalf("kept %d of %d events, %d of %d bytes", len(kept), len(batch), len(raw), len(whole))
	}
	if got := fitBatch(batch[:1]); len(got) != 1 {
		t.Fatalf("one event must always be sent, got %d", len(got))
	}
	small := []wire.Event{{ID: "a"}, {ID: "b"}}
	if got := fitBatch(small); len(got) != 2 {
		t.Fatalf("a small batch is sent whole, got %d", len(got))
	}
}

// An offered update is fetched, checked and swapped in, and Run returns
// ErrRestart; after the restart the first sync confirms it and the next
// report says so.
func TestOfferedUpdateIsAppliedAndConfirmed(t *testing.T) {
	old := Version
	Version = "0.2.4"
	t.Cleanup(func() { Version = old })
	fresh := []byte("agent 0.2.5")
	sum := sha256.Sum256(fresh)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keys := releaseKeys
	releaseKeys = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { releaseKeys = keys })
	f := newManager(t, nil)
	dir := enrolled(t, f.srv.URL)
	exe := filepath.Join(t.TempDir(), "deceptionfield-agent")
	os.WriteFile(exe, []byte("agent 0.2.4"), 0o755)
	l := fast()
	l.executable = func() (string, error) { return exe, nil }
	f.set(func(f *manager) {
		f.updates = true
		f.binary = fresh
		f.sums = []byte(hex.EncodeToString(sum[:]) + "  deceptionfield-agent-linux-amd64\n")
		f.sig = ed25519.Sign(priv, f.sums)
		f.offer = &wire.AgentUpdate{Version: "0.2.5", Name: "deceptionfield-agent-linux-amd64",
			URL: "/agent/download/deceptionfield-agent-linux-amd64", SHA256: hex.EncodeToString(sum[:])}
	})
	r := start(t, dir, l)
	select {
	case err := <-r.done:
		r.cancel = nil
		r.engine.Close()
		r.spool.Close()
		if !errors.Is(err, ErrRestart) {
			t.Fatalf("Run = %v; want ErrRestart", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after the update")
	}
	if b, _ := os.ReadFile(exe); string(b) != "agent 0.2.5" {
		t.Fatalf("binary = %q", b)
	}
	Version = "0.2.5"
	f.set(func(f *manager) { f.offer = nil; f.reports = nil })
	start(t, dir, l)
	eventually(t, "an update block", func() bool {
		var got map[string]any
		f.get(func(f *manager) {
			if n := len(f.reports); n > 0 {
				got, _ = f.reports[n-1]["update"].(map[string]any)
			}
		})
		return got != nil && got["state"] == "updated" && got["to_version"] == "0.2.5"
	})
}

// A manager that does not take the update block never sees it.
func TestUpdateBlockGoesOnlyToAManagerThatTakesIt(t *testing.T) {
	f := newManager(t, nil)
	dir := enrolled(t, f.srv.URL)
	os.WriteFile(filepath.Join(dir, "update.json"),
		[]byte(`{"from":"0.2.4","to":"0.2.5","at":"2026-12-01T10:00:00Z","result":"rolled-back"}`), 0o600)
	start(t, dir, fast())
	eventually(t, "reports", func() bool {
		var n int
		f.get(func(f *manager) { n = len(f.reports) })
		return n > 2
	})
	f.get(func(f *manager) {
		for _, rep := range f.reports {
			if _, ok := rep["update"]; ok {
				t.Fatalf("update sent to an older manager: %v", rep)
			}
		}
	})
}

func TestKeptCopiesNeverUpdateThemselves(t *testing.T) {
	for exe, want := range map[string]bool{"/usr/local/bin/deceptionfield-agent": true,
		"/usr/local/bin/deceptionfield-agent.previous": false, `C:\Agent\deceptionfield-agent.exe.new`: false,
		"/opt/df/deceptionfield-agent.failed": false} {
		if replaceable(exe) != want {
			t.Errorf("replaceable(%q) = %v", exe, !want)
		}
	}
}

// The first build of 0.2.4 refuses a report with more than 48 capabilities
// (96 since). The most an agent can say stays within it: what it serves
// (Capabilities, the host listeners included), and then three for profiles,
// low ports, the open watcher, the reach check and a second try of an update.
func TestCapabilitiesFitTheContract(t *testing.T) {
	most := len(Capabilities) + 7
	if most > 48 {
		t.Fatalf("an agent may report %d capabilities", most)
	}
}

// A manager restored to an older release refuses what the newer one had asked
// the agent to report. The agent goes back to the plain report by itself: it
// needs no restart, on any host of the fleet.
func TestAManagerPutBackToAnOlderReleaseIsReportedToAgain(t *testing.T) {
	port := freePort(t)
	f := newManager(t, &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{}, PerAddress: true,
		Listeners: []wire.Listener{{ID: "ftp", Protocol: "ftp", Port: &port}}})
	f.takes = true
	start(t, enrolled(t, f.srv.URL), fast())
	eventually(t, "a report with the optional blocks", func() (ok bool) {
		f.get(func(f *manager) {
			for _, rep := range f.reports {
				_, health := rep["health"]
				_, persona := rep["persona"]
				ok = ok || health && persona
			}
		})
		return ok
	})
	var before int
	f.get(func(f *manager) { f.takes, f.old, before = false, true, len(f.reports) })
	eventually(t, "a report the older manager takes", func() (ok bool) {
		f.get(func(f *manager) {
			for _, rep := range f.reports[before:] {
				_, health := rep["health"]
				_, persona := rep["persona"]
				_, service := rep["service"]
				ok = ok || !health && !persona && !service
			}
		})
		return ok
	})
	// And with the newer one back, everything again.
	f.get(func(f *manager) { f.takes, f.old, before = true, false, len(f.reports) })
	eventually(t, "the optional blocks again", func() (ok bool) {
		f.get(func(f *manager) {
			for _, rep := range f.reports[before:] {
				_, health := rep["health"]
				ok = ok || health
			}
		})
		return ok
	})
}

// A failed download waits an hour, unless an admin asks for the version again.
func TestAnAdminWhoAsksAgainIsNotKeptWaiting(t *testing.T) {
	old := Version
	Version = "0.2.4"
	t.Cleanup(func() { Version = old })
	fetched := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetched++
		http.NotFound(w, r)
	}))
	defer srv.Close()
	exe := filepath.Join(t.TempDir(), "deceptionfield-agent")
	u, err := newUpdater(t.TempDir(), func() (string, error) { return exe, nil })
	if err != nil {
		t.Fatal(err)
	}
	offer := &wire.AgentUpdate{Version: "0.2.5", Name: "a", URL: "/a", SHA256: strings.Repeat("ab", 32)}
	for _, c := range []struct {
		again string
		want  int
	}{{"", 1}, {"", 1}, {"1", 2}, {"1", 2}, {"2", 3}} {
		offer.Again = c.again
		if err := u.offered(context.Background(), wire.NewClient(srv.URL, srv.Client()), srv.URL, offer); err != nil {
			t.Fatal(err)
		}
		if fetched != c.want {
			t.Errorf("again %q: fetched %d times, want %d", c.again, fetched, c.want)
		}
	}
}
