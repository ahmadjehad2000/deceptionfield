//go:build linux

package listener

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// A veth pair: this side (dfa0, 10.213.0.1/24) is the agent's host; the other
// (dfb0, 10.213.0.2/24) is in its own network namespace, standing for another
// device on the LAN.
func lan(t *testing.T) func(args ...string) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("decoy hosts need root")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs ip (iproute2)")
	}
	run := func(args ...string) (string, error) {
		out, err := exec.Command("ip", args...).CombinedOutput()
		return string(out), err
	}
	run("netns", "del", "dfpeer")
	run("link", "del", "dfa0")
	if out, err := run("link", "add", "dfa0", "type", "veth", "peer", "name", "dfb0"); err != nil {
		t.Skipf("cannot create a veth pair here: %s", out)
	}
	t.Cleanup(func() {
		run("netns", "del", "dfpeer")
		run("link", "del", "dfa0")
	})
	for _, args := range [][]string{
		{"netns", "add", "dfpeer"}, {"link", "set", "dfb0", "netns", "dfpeer"},
		{"addr", "add", "10.213.0.1/24", "dev", "dfa0"}, {"link", "set", "dfa0", "up"},
		{"-n", "dfpeer", "addr", "add", "10.213.0.2/24", "dev", "dfb0"}, {"-n", "dfpeer", "link", "set", "dfb0", "up"},
		{"-n", "dfpeer", "link", "set", "lo", "up"},
	} {
		if out, err := run(args...); err != nil {
			t.Skipf("cannot build the test LAN (ip %s): %s", strings.Join(args, " "), out)
		}
	}
	return func(args ...string) string {
		out, _ := run(args...)
		return out
	}
}

// peer runs Python in the other device's namespace.
func peer(t *testing.T, script string) {
	t.Helper()
	out, err := exec.Command("ip", "netns", "exec", "dfpeer", "python3", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("peer: %v: %s", err, out)
	}
}

func waitState(t *testing.T, e *Engine, m *wire.Manifest, done func(wire.State) bool) wire.State {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		st := e.Reconcile(m, 1)["hosts"]
		if done(st) {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("state never settled: %+v", st)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestDecoyHostsOnARealLAN(t *testing.T) {
	ip := lan(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("needs python3 for the other device")
	}
	rec := newRecorder()
	e := New("0.0.0.0", rec.sink)
	e.anyPort = true
	e.streamTime = 200 * time.Millisecond
	e.timing.probes, e.timing.probeWait = 2, 300*time.Millisecond
	e.SetCapture(2, "standard")
	t.Cleanup(e.Close)
	m := &wire.Manifest{SchemaVersion: 1, Listeners: []wire.Listener{
		{ID: "ssh", Protocol: "tcp", Port: intPtr(0)},
		{ID: "hosts", Protocol: DecoyHostProtocol, Addresses: []string{"10.213.0.200", "10.213.0.2", "172.31.250.9", "10.213.0.1"}},
	}}
	st := waitState(t, e, m, func(st wire.State) bool { return st.Ready && !strings.Contains(st.Reason, "Claiming") })
	for _, want := range []string{"10.213.0.2 in use", "172.31.250.9 off-subnet", "10.213.0.1 is the host's"} {
		if !strings.Contains(st.Reason, want) {
			t.Errorf("reason %q lacks %q", st.Reason, want)
		}
	}
	if st.Port != nil || *st.Actual != 1 {
		t.Fatalf("%+v", st)
	}
	if out := ip("-4", "addr", "show", "dev", "dfa0"); !strings.Contains(out, "10.213.0.200/32") || !strings.Contains(out, "dfa0:df") {
		t.Fatalf("address not added: %s", out)
	}
	_, port, _ := net.SplitHostPort(e.addr("ssh"))
	// The other device scans the decoy host's port: it asks where the address is, then connects and sends nothing.
	peer(t, fmt.Sprintf("import socket; s = socket.create_connection(('10.213.0.200', %s), 3); s.close()", port))
	seen := map[string]wire.Event{}
	for len(seen) < 2 {
		ev := rec.next(t)
		seen[ev.Action] = ev
	}
	probe, conn := seen["probe"], seen["connect"]
	if probe.Listener != "hosts" || probe.Outcome != "seen" || probe.Peer != "10.213.0.2" ||
		probe.Detail.Stream.Local != "10.213.0.200" || probe.Detail.Stream.Facts["via"] != "arp" {
		t.Fatalf("probe: %+v %+v", probe, probe.Detail.Stream)
	}
	if conn.Listener != "ssh" || conn.Peer != "10.213.0.2" || conn.Detail.Stream.Local != "10.213.0.200" ||
		conn.Detail.Stream.BytesIn != 0 {
		t.Fatalf("connect: %+v %+v", conn, conn.Detail.Stream)
	}
	// A connection to the host's own address does not name a decoy host.
	peer(t, fmt.Sprintf("import socket; s = socket.create_connection(('10.213.0.1', %s), 3); s.close()", port))
	if ev := rec.next(t); ev.Action != "connect" || ev.Detail.Stream.Local != "" {
		t.Fatalf("own address: %+v %+v", ev, ev.Detail.Stream)
	}
	// The other device claims the decoy address: the agent gives it up at once.
	peer(t, `
import socket, struct, fcntl
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("dfb0", 0))
mac = fcntl.ioctl(s.fileno(), 0x8927, struct.pack("256s", b"dfb0"))[18:24]
ip = socket.inet_aton("10.213.0.200")
arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + mac + ip + b"\0" * 6 + ip
s.send(b"\xff" * 6 + mac + b"\x08\x06" + arp)
`)
	st = waitState(t, e, m, func(st wire.State) bool { return strings.Contains(st.Reason, "10.213.0.200 claimed by") })
	if st.Ready {
		t.Fatalf("nothing is held, yet %+v", st)
	}
	if out := ip("-4", "addr", "show", "dev", "dfa0"); strings.Contains(out, "10.213.0.200") {
		t.Fatalf("address kept after a conflict: %s", out)
	}
	// A fresh plan claims a new address; withdrawing the listener removes it.
	m.Listeners[1].Addresses = []string{"10.213.0.201"}
	waitState(t, e, m, func(st wire.State) bool { return st.Ready && st.Reason == "" })
	if out := ip("-4", "addr", "show", "dev", "dfa0"); !strings.Contains(out, "10.213.0.201/32") {
		t.Fatalf("not claimed: %s", out)
	}
	e.Reconcile(&wire.Manifest{SchemaVersion: 1, Listeners: m.Listeners[:1]}, 2)
	if out := ip("-4", "addr", "show", "dev", "dfa0"); strings.Contains(out, "10.213.0.201") {
		t.Fatalf("address left after withdrawal: %s", out)
	}
}
