package hitlog

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// head is the form that syslog servers, and Wazuh, read without being told.
var head = regexp.MustCompile(`^<8[45]>[A-Z][a-z]{2} [ 0-9]\d \d\d:\d\d:\d\d \S+ my-agent\[\d+\]: (\{.*\})\n?$`)

func parse(t *testing.T, raw string) Line {
	t.Helper()
	m := head.FindStringSubmatch(raw)
	if m == nil {
		t.Fatalf("not a syslog line: %q", raw)
	}
	var l Line
	if err := json.Unmarshal([]byte(m[1]), &l); err != nil || l.Schema != Schema {
		t.Fatalf("%v: %q", err, raw)
	}
	return l
}

func serve(l *Log) {
	port := 22
	l.Serve([]wire.Listener{{ID: "ssh", Protocol: "ssh", Port: &port}, {ID: "files", Protocol: "file"}}, map[string]string{"pay": "/srv/share/payroll.xlsx"})
}

func signIn() wire.Event {
	password, digest := "Winter2026!", "9f86d081884c7d65"
	return wire.Event{ID: "e1", Listener: "ssh", Peer: "10.1.2.3", Action: "login", Outcome: "refused", Observed: time.Now(),
		Detail: &wire.Detail{Credential: &wire.Credential{Method: "password", Username: "root\n<84>forged", Password: &password, PasswordDigest: &digest}}}
}

func TestEachHitIsALineWithoutAPassword(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	l, err := Open("udp://"+server.LocalAddr().String(), "my-agent", nil)
	if err != nil || l.Kind() != "syslog" {
		t.Fatal(err)
	}
	serve(l)
	l.Hit(signIn())
	pay := "pay"
	l.Hit(wire.Event{ID: "e2", Listener: "files", Placement: &pay, Action: "open", Outcome: "opened", Actor: &wire.Actor{User: "j.doe", Process: "/usr/bin/cat", Pid: 7}})
	l.Serve([]wire.Listener{{ID: "files", Protocol: "file"}}, nil)
	l.Close()
	buf := make([]byte, 65536)
	var got []Line
	all := ""
	for range 5 {
		server.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := server.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		all += string(buf[:n])
		got = append(got, parse(t, string(buf[:n])))
	}
	for i, kind := range []string{"start", "hit", "hit", "plan", "stop"} {
		if got[i].Kind != kind || got[i].N != i+1 || got[i].Run != got[0].Run || got[i].Lost != 0 {
			t.Errorf("line %d: %+v", i, got[i])
		}
	}
	if s := got[1]; s.Protocol != "ssh" || s.Port != 22 || s.Peer != "10.1.2.3" || !strings.HasPrefix(s.User, "root") {
		t.Errorf("%+v", s)
	}
	if f := got[2]; f.File != "/srv/share/payroll.xlsx" || f.Actor.User != "j.doe" {
		t.Errorf("%+v", f)
	}
	if p := got[3]; strings.Join(p.Removed, ",") != "/srv/share/payroll.xlsx,ssh" || *p.Left != 1 {
		t.Errorf("%+v", p)
	}
	for _, secret := range []string{"Winter", "9f86d081"} {
		if strings.Contains(all, secret) {
			t.Errorf("%q is in the log", secret)
		}
	}
	if strings.Count(all, "\n") != 5 {
		t.Error("an intruder can write lines of their own")
	}
}

// The server is away, and comes back: nothing waits for it, nothing is lost.
func TestAServerThatIsAwayHoldsNothingUp(t *testing.T) {
	first, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := first.Addr().String()
	l, err := Open("tcp://"+address, "my-agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := first.Accept()
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if text, _ := bufio.NewReader(c).ReadString('\n'); parse(t, text).Kind != "start" {
		t.Fatal(text)
	}
	c.Close()
	first.Close()
	time.Sleep(50 * time.Millisecond)
	begin := time.Now()
	for range 500 {
		l.Hit(signIn())
	}
	if took := time.Since(begin); took > time.Second {
		t.Fatalf("500 hits waited %v for a log server that is away", took)
	}
	again, err := net.Listen("tcp", address)
	if err != nil {
		t.Skip(err) // Somebody else has the port now.
	}
	defer again.Close()
	again.(*net.TCPListener).SetDeadline(time.Now().Add(10 * time.Second))
	if c, err = again.Accept(); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	for want := 2; want <= 501; want++ {
		text, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if got := parse(t, text); got.N != want {
			t.Fatalf("line %d came where %d was due", got.N, want)
		}
	}
	l.Close()
}

func TestAFloodIsCountedAndNotWritten(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	l, _ := Open("udp://"+server.LocalAddr().String(), "my-agent", nil)
	now := time.Now()
	l.mu.Lock()
	l.now = func() time.Time { return now }
	l.mu.Unlock()
	for range perMinute + 500 {
		l.Hit(signIn())
	}
	l.mu.Lock()
	lost, n := l.lost, l.n
	now = now.Add(time.Minute)
	l.mu.Unlock()
	if lost < 400 || n != perMinute+501 {
		t.Fatalf("%d of %d lost", lost, n)
	}
	eventually(t, func() bool { return len(l.lines) == 0 })
	l.Hit(signIn())
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lost != 0 {
		t.Error("the next line does not say what is missing")
	}
}

func eventually(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("it did not happen")
}

func TestStoppingWaitsForNobody(t *testing.T) {
	l, err := Open("tcp://127.0.0.1:1", "my-agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	l.Close()
	if took := time.Since(begin); took > lastWords+time.Second {
		t.Errorf("%v", took)
	}
	l.Hit(signIn()) // A late one must not end the agent.
}

func TestATargetThatMeansNothingIsSaid(t *testing.T) {
	for _, target := range []string{"syslog", "10.0.0.5", "udp://10.0.0.5", "http://10.0.0.5:514", "tcp://a:1/x", "tcp://u:p@a:1", "System", " "} {
		if l, err := Open(target, "a", nil); err == nil || l != nil || !strings.Contains(err.Error(), "log_hits") {
			t.Errorf("%q: %v", target, err)
		}
	}
	if l, err := Open("", "a", nil); err != nil || l != nil || l.Kind() != "" {
		t.Error("no log is not an error")
	}
	var none *Log
	none.Hit(signIn())
	none.Serve(nil, nil)
	none.Close()
	_ = fmt.Sprint(none)
}
