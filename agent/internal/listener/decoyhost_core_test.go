package listener

import (
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/pcap"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// fakeOS is an OS address table: detection finishes when the test says.
type fakeOS struct {
	mu     sync.Mutex
	addrs  map[string]hostAddr
	detect bool
}

func (f *fakeOS) addresses() map[string]hostAddr {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]hostAddr{}
	for k, v := range f.addrs {
		out[k] = v
	}
	return out
}

func (f *fakeOS) add(ifi net.Interface, ip net.IP) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addrs[ipString(ip)] = hostAddr{index: ifi.Index, prefix: 32, mine: true, tentative: f.detect}
	return nil
}

func (f *fakeOS) remove(_ net.Interface, ip net.IP) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.addrs, ipString(ip))
	return nil
}

func (f *fakeOS) detects(bool) bool { return f.detect }

func (f *fakeOS) set(a string, h hostAddr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addrs[a] = h
}

// fakeWire is a neighbour watch: it keeps what was sent.
type fakeWire struct {
	mu   sync.Mutex
	sent [][]byte
}

func (w *fakeWire) Send(f []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sent = append(w.sent, f)
	return nil
}

func (w *fakeWire) Close() error { return nil }

var lanMAC = net.HardwareAddr{2, 0xdf, 0, 0, 0, 1}

func portable(t *testing.T, os *fakeOS, w *fakeWire, addrs ...string) (*portableHosts, *recorder) {
	rec := newRecorder()
	e := New("0.0.0.0", rec.sink)
	e.SetCapture(2, "standard")
	e.timing.probes, e.timing.probeWait = 2, 10*time.Millisecond
	t.Cleanup(e.Close)
	watch := func(net.Interface, func([]byte)) (pcap.Neighbours, error) {
		if w == nil {
			return nil, pcap.ErrNoBackend
		}
		return w, nil
	}
	d := newPortableHosts(e, "hosts", os, watch)
	d.lan = func(ip net.IP) (net.Interface, bool) {
		return net.Interface{Index: 4, Name: "en0", HardwareAddr: lanMAC},
			strings.HasPrefix(ip.String(), "10.9.0.") || strings.HasPrefix(ip.String(), "fd00:9::")
	}
	d.plan = &plan{revision: 5, listener: wire.Listener{ID: "hosts", Protocol: DecoyHostProtocol, Addresses: addrs}}
	d.want = addrs
	return d, rec
}

func ethernet(src net.HardwareAddr, kind uint16, body []byte) []byte {
	f := append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, src...)
	return append(append(f, byte(kind>>8), byte(kind)), body...)
}

func ndFrame(src net.HardwareAddr, from string, msg []byte) []byte {
	ip := make([]byte, 40)
	ip[0], ip[6], ip[7] = 0x60, 58, 255
	copy(ip[8:24], net.ParseIP(from).To16())
	return ethernet(src, 0x86dd, append(ip, msg...))
}

// Where the OS checks for duplicates (Windows; IPv6 on macOS) an address is
// held once its check passes, and given up when it fails.
func TestPortableHostsWaitForTheOSCheck(t *testing.T) {
	os := &fakeOS{detect: true, addrs: map[string]hostAddr{
		"10.9.0.1":   {index: 4, prefix: 24},
		"10.9.0.77":  {index: 4, prefix: 32, mine: true}, // left by the agent before it stopped
		"fd00:9::50": {index: 4, prefix: 128, mine: true, tentative: true},
	}}
	d, _ := portable(t, os, nil, "10.9.0.200", "fd00:9::200", "10.9.0.1", "10.9.0.77", "fd00:9::50", "192.168.7.7")
	d.sync()
	if d.held["10.9.0.77"] == nil || d.problem["10.9.0.1"] != "is the host's" || d.problem["192.168.7.7"] != "off-subnet" ||
		d.dad["10.9.0.200"] == nil || d.dad["fd00:9::200"] == nil || d.dad["fd00:9::50"] == nil {
		t.Fatalf("held %v dad %v problems %v", d.held, d.dad, d.problem)
	}
	os.set("10.9.0.200", hostAddr{index: 4, prefix: 32, mine: true})
	os.set("fd00:9::200", hostAddr{index: 4, prefix: 128, mine: true, duplicate: true})
	os.set("fd00:9::50", hostAddr{index: 4, prefix: 128, mine: true})
	d.sync()
	if d.held["10.9.0.200"] == nil || d.held["fd00:9::50"] == nil || d.problem["fd00:9::200"] != "in use" || len(d.dad) != 0 {
		t.Fatalf("held %v dad %v problems %v", d.held, d.dad, d.problem)
	}
	if _, left := os.addrs["fd00:9::200"]; left {
		t.Fatal("a duplicate was left on the interface")
	}
	st := d.apply(d.plan)
	if !st.Ready || !strings.Contains(st.Reason, "in use") {
		t.Fatalf("%+v", st)
	}
	// Without a watch the reason says so once every address is settled.
	d.want = []string{"10.9.0.200"}
	d.plan.listener.Addresses = d.want
	d.sync()
	if st := d.apply(d.plan); !st.Ready || !strings.Contains(st.Reason, "not seen") {
		t.Fatalf("%+v", st)
	}
	d.want = nil
	d.sync()
	if len(os.addresses()) != 1 {
		t.Fatalf("withdrawn addresses left: %v", os.addrs)
	}
}

// Where it does not (IPv4 on macOS), the agent probes through the watch, and
// a device that answers keeps its address.
func TestPortableHostsProbeIPv4(t *testing.T) {
	os := &fakeOS{addrs: map[string]hostAddr{}}
	w := &fakeWire{}
	d, rec := portable(t, os, w, "10.9.0.200", "10.9.0.201")
	other := net.HardwareAddr{2, 0, 0, 0, 0, 9}
	go func() {
		for range 2000 { // Until it has asked, however busy this machine is.
			w.mu.Lock()
			asked := len(w.sent) > 0
			w.mu.Unlock()
			if asked {
				break
			}
			time.Sleep(time.Millisecond)
		}
		// Someone has .201: it answers the probe.
		d.frame(ethernet(other, 0x0806, arpPacket{op: arpReply, senderHW: other, senderIP: net.ParseIP("10.9.0.201"),
			targetHW: lanMAC, targetIP: net.IPv4zero}.bytes()))
	}()
	d.sync()
	if d.held["10.9.0.200"] == nil || d.problem["10.9.0.201"] != "in use" {
		t.Fatalf("held %v problems %v", d.held, d.problem)
	}
	w.mu.Lock()
	probes, announcements := 0, 0
	for _, f := range w.sent {
		a, _ := parseARP(f[14:])
		switch {
		case a.senderIP.Equal(net.IPv4zero):
			probes++
		case a.senderIP.Equal(a.targetIP):
			announcements++
		}
	}
	w.mu.Unlock()
	if probes != 4 || announcements != 2 {
		t.Fatalf("%d probes, %d announcements", probes, announcements)
	}
	// Someone asks for the decoy: a contact. Then another device claims it.
	asker := net.ParseIP("10.9.0.40").To4()
	d.frame(ethernet(other, 0x0806, arpPacket{op: arpRequest, senderHW: other, senderIP: asker,
		targetIP: net.ParseIP("10.9.0.200")}.bytes()))
	ev := rec.next(t)
	if ev.Action != "probe" || ev.Peer != "10.9.0.40" || ev.Detail.Stream.Local != "10.9.0.200" ||
		ev.Detail.Stream.Facts["via"] != "arp" {
		t.Fatalf("%+v %+v", ev, ev.Detail.Stream)
	}
	d.frame(ethernet(other, 0x0806, announcement(other, net.ParseIP("10.9.0.200").To4()).bytes()))
	if d.held["10.9.0.200"] != nil || !strings.HasPrefix(d.problem["10.9.0.200"], "claimed by") {
		t.Fatalf("held %v problems %v", d.held, d.problem)
	}
}

func TestPortableHostsSeeNeighbourDiscovery(t *testing.T) {
	os := &fakeOS{detect: true, addrs: map[string]hostAddr{"fd00:9::200": {index: 4, prefix: 128, mine: true}}}
	w := &fakeWire{}
	d, rec := portable(t, os, w, "fd00:9::200")
	d.sync()
	other := net.HardwareAddr{2, 0, 0, 0, 0, 9}
	d.frame(ndFrame(other, "fd00:9::9", ns("fd00:9::200", nil))) // the sender's MAC from the frame
	ev := rec.next(t)
	if ev.Peer != "fd00:9::9" || ev.Detail.Stream.Facts["via"] != "ndp" || ev.Detail.Stream.Facts["mac"] != other.String() {
		t.Fatalf("%+v %+v", ev, ev.Detail.Stream)
	}
	d.frame(ndFrame(other, "::", ns("fd00:9::200", nil)))
	if d.held["fd00:9::200"] != nil || d.problem["fd00:9::200"] != "wanted by unknown" {
		t.Fatalf("held %v problems %v", d.held, d.problem)
	}
	d.frame(ndFrame(other, "fd00:9::9", []byte{ndSolicit})) // short: ignored
}

func TestIfconfigOutput(t *testing.T) {
	out := "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n" +
		"\tinet 127.0.0.1 netmask 0xff000000\n\tinet6 ::1 prefixlen 128\n" +
		"en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n" +
		"\tether a4:83:e7:00:00:01\n" +
		"\tinet6 fe80::1c2b:aaaa:bbbb:cccc%en0 prefixlen 64 secured scopeid 0xe\n" +
		"\tinet 192.168.1.23 netmask 0xffffff00 broadcast 192.168.1.255\n" +
		"\tinet 192.168.1.200 netmask 0xffffffff broadcast 192.168.1.200\n" +
		"\tinet6 fd00::200 prefixlen 128 tentative\n" +
		"\tinet6 fd00::201 prefixlen 128 duplicated\n" +
		"\tnd6 options=201<PERFORMNUD,DAD>\n"
	got := parseIfconfig(out)
	want := map[string]ifconfigAddr{
		"127.0.0.1":                 {iface: "lo0", prefix: 8},
		"::1":                       {iface: "lo0", prefix: 128},
		"fe80::1c2b:aaaa:bbbb:cccc": {iface: "en0", prefix: 64},
		"192.168.1.23":              {iface: "en0", prefix: 24},
		"192.168.1.200":             {iface: "en0", prefix: 32, mine: true},
		"fd00::200":                 {iface: "en0", prefix: 128, mine: true, tentative: true},
		"fd00::201":                 {iface: "en0", prefix: 128, mine: true, duplicate: true},
	}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for ip, a := range want {
		if got[ip] != a {
			t.Errorf("%s: %+v, want %+v", ip, got[ip], a)
		}
	}
}

// ns is a neighbour solicitation for target with a source link-layer option.
func ns(target string, mac net.HardwareAddr) []byte {
	b := make([]byte, 24, 32)
	b[0] = ndSolicit
	copy(b[8:], net.ParseIP(target).To16())
	if mac != nil {
		b = append(append(b, 1, 1), mac...)
	}
	return b
}
