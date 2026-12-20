//go:build linux

package listener

import (
	"encoding/binary"
	"net"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// kernel6 stands in for the kernel's IPv6 addresses.
type kernel6 struct {
	mu    sync.Mutex
	addrs map[string]addr6
	ops   []string
}

func fakeKernel6(t *testing.T, addrs map[string]addr6) *kernel6 {
	k := &kernel6{addrs: addrs}
	oldA, oldC, oldI := addresses6, change6, iface6
	t.Cleanup(func() { addresses6, change6, iface6 = oldA, oldC, oldI })
	addresses6 = func() map[string]addr6 {
		k.mu.Lock()
		defer k.mu.Unlock()
		out := map[string]addr6{}
		for a, v := range k.addrs {
			out[a] = v
		}
		return out
	}
	change6 = func(op uint16, ifi net.Interface, ip net.IP) error {
		k.mu.Lock()
		defer k.mu.Unlock()
		if op == syscall.RTM_NEWADDR {
			k.addrs[ip.String()] = addr6{index: ifi.Index, prefix: 128, flags: ifaNoPrefix | ifaTent}
			k.ops = append(k.ops, "add "+ip.String())
		} else {
			delete(k.addrs, ip.String())
			k.ops = append(k.ops, "del "+ip.String())
		}
		return nil
	}
	iface6 = func(ip net.IP) (net.Interface, bool) {
		return net.Interface{Index: 7, Name: "eth0"}, strings.HasPrefix(ip.String(), "fd00:1::")
	}
	return k
}

func (k *kernel6) set(a string, flags uint32) {
	k.mu.Lock()
	defer k.mu.Unlock()
	v := k.addrs[a]
	v.flags = flags
	k.addrs[a] = v
}

func testHosts6(t *testing.T, addrs ...string) (*decoyHosts, *recorder) {
	rec := newRecorder()
	e := New("0.0.0.0", rec.sink)
	e.SetCapture(2, "standard")
	t.Cleanup(e.Close)
	d := &decoyHosts{e: e, id: "hosts", held: map[string]*claim{}, problem: map[string]string{},
		probing: map[string]string{}, folded: map[string]time.Time{}, fd: -1, fd6: 99, dad: map[string]*claim{},
		wake: make(chan struct{}, 1), quit: make(chan struct{})}
	d.plan = &plan{revision: 3, listener: wire.Listener{ID: "hosts", Protocol: DecoyHostProtocol, Addresses: addrs}}
	d.want = addrs
	return d, rec
}

func TestIPv6ClaimsWaitForDuplicateAddressDetection(t *testing.T) {
	k := fakeKernel6(t, map[string]addr6{
		"fd00:1::1":  {index: 7, prefix: 64},                      // the host's own
		"fd00:1::77": {index: 7, prefix: 128, flags: ifaNoPrefix}, // added before the agent last stopped
	})
	d, _ := testHosts6(t, "fd00:1::200", "fd00:1::201", "fd00:1::1", "fd00:1::77", "fd00:9::5")
	d.sync()
	if d.problem["fd00:1::1"] != "is the host's" || d.problem["fd00:9::5"] != "off-subnet" || d.held["fd00:1::77"] == nil {
		t.Fatalf("problems %v held %v", d.problem, d.held)
	}
	if d.dad["fd00:1::200"] == nil || d.dad["fd00:1::201"] == nil || d.held["fd00:1::200"] != nil {
		t.Fatalf("not waiting for detection: %v", d.dad)
	}
	if st := d.apply(d.plan); !strings.Contains(st.Reason, "is the host's") || !st.Ready {
		t.Fatalf("%+v", st)
	}
	if d.pace() != 300*time.Millisecond {
		t.Fatal("no quick pass while detection runs")
	}
	// Detection passes for one; another node has the other.
	k.set("fd00:1::200", ifaNoPrefix)
	k.set("fd00:1::201", ifaNoPrefix|ifaTent|ifaDADFail)
	d.sync()
	if d.held["fd00:1::200"] == nil || d.problem["fd00:1::201"] != "in use" || len(d.dad) != 0 {
		t.Fatalf("held %v problems %v dad %v", d.held, d.problem, d.dad)
	}
	if _, left := k.addrs["fd00:1::201"]; left {
		t.Fatal("a duplicate address was left on the interface")
	}
	if d.e.decoys.local(&net.TCPAddr{IP: net.ParseIP("fd00:1::200")}) != "fd00:1::200" {
		t.Fatal("connections to the address do not name it")
	}
	// Dropped from the plan: removed.
	d.want = []string{"fd00:1::77"}
	d.sync()
	if _, left := k.addrs["fd00:1::200"]; left || d.held["fd00:1::200"] != nil {
		t.Fatalf("withdrawn address kept: %v", k.ops)
	}
}

func TestNeighbourDiscoveryMessages(t *testing.T) {
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 9}
	m, ok := parseND(ns("fd00:1::200", mac), net.ParseIP("fd00:1::9"))
	if !ok || m.kind != ndSolicit || m.target.String() != "fd00:1::200" || m.mac.String() != mac.String() {
		t.Fatalf("%+v %v", m, ok)
	}
	na := ns("fd00:1::200", mac)
	na[0], na[24] = ndAdvert, 2
	if m, ok := parseND(na, net.ParseIP("fd00:1::9")); !ok || m.kind != ndAdvert || m.mac.String() != mac.String() {
		t.Fatalf("advert %+v", m)
	}
	for _, bad := range [][]byte{ns("fd00:1::200", nil)[:20], append([]byte{128}, make([]byte, 23)...),
		append([]byte{ndSolicit, 1}, make([]byte, 22)...), append(ns("fd00:1::200", nil), 1, 0, 0, 0, 0, 0, 0, 0)} {
		if m, ok := parseND(bad, nil); ok && m.mac != nil {
			t.Fatalf("accepted %x", bad)
		}
	}
}

func TestIPv6ContactsAndConflicts(t *testing.T) {
	fakeKernel6(t, map[string]addr6{"fd00:1::200": {index: 7, prefix: 128, flags: ifaNoPrefix},
		"fd00:1::201": {index: 7, prefix: 128, flags: ifaNoPrefix}})
	d, rec := testHosts6(t, "fd00:1::200", "fd00:1::201")
	d.sync()
	if len(d.held) != 2 {
		t.Fatalf("%v", d.held)
	}
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 9}
	from := net.ParseIP("fd00:1::9")
	m, _ := parseND(ns("fd00:1::200", mac), from)
	d.seen6(m)
	d.seen6(m) // folded
	ev := rec.next(t)
	if ev.Action != "probe" || ev.Outcome != "seen" || ev.Peer != "fd00:1::9" || ev.Listener != "hosts" ||
		ev.Detail.Stream.Local != "fd00:1::200" || ev.Detail.Stream.Facts["via"] != "ndp" ||
		ev.Detail.Stream.Facts["mac"] != mac.String() {
		t.Fatalf("%+v %+v", ev, ev.Detail.Stream)
	}
	// Another node checks the address for itself (from ::), then one advertises the other.
	m, _ = parseND(ns("fd00:1::200", nil), net.IPv6unspecified)
	d.seen6(m)
	na := ns("fd00:1::201", mac)
	na[0], na[24] = ndAdvert, 2
	m, _ = parseND(na, from)
	d.seen6(m)
	if d.problem["fd00:1::200"] != "wanted by unknown" || d.problem["fd00:1::201"] != "claimed by "+mac.String() || len(d.held) != 0 {
		t.Fatalf("problems %v held %v", d.problem, d.held)
	}
	if n := rec.count(); n != 1 {
		t.Fatalf("%d events", n)
	}
}

func TestIPv6AddressMessages(t *testing.T) {
	ip := net.ParseIP("fd00:1::200")
	body := addrBody6(syscall.RTM_NEWADDR, 7, ip)
	msg := binary.NativeEndian.AppendUint32(nil, uint32(syscall.NLMSG_HDRLEN+len(body)))
	msg = binary.NativeEndian.AppendUint16(msg, syscall.RTM_NEWADDR)
	msg = append(msg, make([]byte, 10)...)
	got := parseAddrs6(append(msg, body...))
	if a := got["fd00:1::200"]; a.index != 7 || a.prefix != 128 || a.flags != ifaNoPrefix {
		t.Fatalf("%+v", got)
	}
	if del := addrBody6(syscall.RTM_DELADDR, 7, ip); len(del) != len(body)-8 {
		t.Fatal("a removal carries flags")
	}
}

// The agent offers IPv6 decoy hosts only where the kernel has IPv6.
func TestIPv6CapabilityFollowsTheKernel(t *testing.T) {
	if _, ok := hostedKinds[DecoyHostProtocol]; !ok {
		t.Skip("decoy hosts need root")
	}
	has := strings.Contains(strings.Join(HostedProtocols(), " "), DecoyHostV6)
	if has != kernelHasIPv6() {
		t.Fatalf("capability %v, kernel %v", has, kernelHasIPv6())
	}
}

// On a kernel with IPv6, a real veth LAN: the claim runs detection, a peer's
// solicitation is a contact, and an address the peer holds is refused.
func TestIPv6DecoyHostsOnARealLAN(t *testing.T) {
	if !kernelHasIPv6() {
		t.Skip("this kernel has no IPv6")
	}
	ip := lan(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("needs python3 for the other device")
	}
	ip("addr", "add", "fd00:213::1/64", "dev", "dfa0", "nodad")
	ip("-n", "dfpeer", "addr", "add", "fd00:213::2/64", "dev", "dfb0", "nodad")
	rec := newRecorder()
	e := New("0.0.0.0", rec.sink)
	e.anyPort = true
	e.streamTime = 200 * time.Millisecond
	e.SetCapture(2, "standard")
	t.Cleanup(e.Close)
	m := &wire.Manifest{SchemaVersion: 1, Listeners: []wire.Listener{
		{ID: "ssh", Protocol: "tcp", Port: intPtr(0)},
		{ID: "hosts", Protocol: DecoyHostProtocol, Addresses: []string{"fd00:213::200", "fd00:213::2"}},
	}}
	st := waitState(t, e, m, func(st wire.State) bool {
		return st.Ready && strings.Contains(st.Reason, "fd00:213::2 in use")
	})
	if out := ip("-6", "addr", "show", "dev", "dfa0"); !strings.Contains(out, "fd00:213::200/128") {
		t.Fatalf("address not added: %s %+v", out, st)
	}
	_, port, _ := net.SplitHostPort(e.addr("ssh"))
	peer(t, "import socket; s = socket.create_connection(('fd00:213::200', "+port+"), 3); s.close()")
	seen := map[string]wire.Event{}
	for len(seen) < 2 {
		ev := rec.next(t)
		seen[ev.Action] = ev
	}
	if p := seen["probe"]; p.Detail.Stream.Facts["via"] != "ndp" || p.Detail.Stream.Local != "fd00:213::200" {
		t.Fatalf("probe %+v", p.Detail.Stream)
	}
	if c := seen["connect"]; c.Peer != "fd00:213::2" || c.Detail.Stream.Local != "fd00:213::200" {
		t.Fatalf("connect %+v %+v", c, c.Detail.Stream)
	}
	e.Reconcile(&wire.Manifest{SchemaVersion: 1, Listeners: m.Listeners[:1]}, 2)
	if out := ip("-6", "addr", "show", "dev", "dfa0"); strings.Contains(out, "fd00:213::200") {
		t.Fatalf("address left after withdrawal: %s", out)
	}
}
