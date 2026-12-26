package listener

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// udpEngine serves protocol on every address of bind's family.
func udpEngine(t *testing.T, protocol, bind string) (port string, rec *recorder) {
	t.Helper()
	rec = newRecorder()
	e := New(bind, rec.sink)
	e.anyPort = true
	e.SetDetail(true)
	e.SetCapture(2, "standard")
	t.Cleanup(e.Close)
	m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{},
		Listeners: []wire.Listener{{ID: "decoy", Protocol: protocol, Port: intPtr(0)}}}
	if st := e.Reconcile(m, 1)["decoy"]; !st.Ready {
		t.Fatalf("not ready: %+v", st)
	}
	_, port, err := net.SplitHostPort(e.addr("decoy"))
	if err != nil {
		t.Fatal(err)
	}
	return port, rec
}

func sipRequest(method, extra string) string {
	return method + " sip:100@decoy SIP/2.0\r\nVia: SIP/2.0/UDP 203.0.113.4:5070;branch=z9hG4bK-1\r\nFrom: <sip:100@decoy>;tag=1\r\n" +
		"To: <sip:100@decoy>\r\nCall-ID: 1@x\r\nCSeq: 1 " + method + "\r\n" + extra + "Content-Length: 0\r\n\r\n"
}

// ask sends one datagram on a connected socket, which takes an answer only
// from the very address it asked, as a phone or a scanner does.
func ask(t *testing.T, c net.Conn, request string) string {
	t.Helper()
	if _, err := c.Write([]byte(request)); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	n, _ := c.Read(buf)
	return string(buf[:n])
}

// A host with several addresses answers from the one that was asked, and the
// event names it. macOS has one loopback address, so it is skipped there.
func TestPacketDecoysAnswerFromTheAddressAsked(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("one loopback address")
	}
	for _, way := range []struct {
		bind  string
		split bool
	}{{"0.0.0.0", splitFamilies}, {"::", splitFamilies}, {"0.0.0.0", true}, {"::", true}} {
		split(t, way.split)
		bind := way.bind
		port, rec := udpEngine(t, "sip", bind)
		for _, host := range []string{"127.0.0.2", "127.0.0.3"} {
			c, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, mustUDP(t, host+":"+port))
			if err != nil {
				t.Fatal(err)
			}
			got := ask(t, c, sipRequest("OPTIONS", ""))
			c.Close()
			if !strings.HasPrefix(got, "SIP/2.0 200 OK") {
				t.Fatalf("bound to %s, asked %s: %q; %s", bind, host, got, waysToAnswer(t, host))
			}
			if ev := rec.next(t); ev.Detail.Stream.Local != host {
				t.Fatalf("bound to %s, asked %s: the event says %q", bind, host, ev.Detail.Stream.Local)
			}
		}
	}
}

// waysToAnswer says what this OS makes of each way to answer from host, for a
// failure on a machine nobody can sign in to.
func waysToAnswer(t *testing.T, host string) string {
	from := netip.MustParseAddr(host)
	dst := asked{to: from, from: from}
	var said []string
	for _, network := range []string{"udp4", "udp"} {
		pc, err := net.ListenPacket(network, "0.0.0.0:0")
		if err != nil {
			said = append(said, err.Error())
			continue
		}
		c := pc.(*net.UDPConn)
		to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.LocalAddr().(*net.UDPAddr).Port}
		for way, send := range map[string]func(*net.UDPAddr) error{
			"told": func(peer *net.UDPAddr) error {
				_, _, err := c.WriteMsgUDP([]byte("x"), sourceControl(dst), peer)
				return err
			},
			"bound": func(peer *net.UDPAddr) error { return writeBound(c, []byte("x"), peer, dst, 128) },
		} {
			client, err := net.DialUDP("udp4", mustUDP(t, "127.0.0.1:0"), &net.UDPAddr{IP: from.AsSlice(), Port: to.Port})
			if err != nil {
				said = append(said, err.Error())
				continue
			}
			sent := send(client.LocalAddr().(*net.UDPAddr))
			client.SetReadDeadline(time.Now().Add(time.Second))
			_, got := client.Read(make([]byte, 1))
			client.Close()
			said = append(said, fmt.Sprintf("%s %s: sent %v, received %v", network, way, sent, got))
		}
		pc.Close()
	}
	return strings.Join(said, "; ")
}

// split serves packet decoys with a socket for each family, as on Windows, or
// with one for both, until the test ends.
func split(t *testing.T, on bool) {
	was := splitFamilies
	splitFamilies = on
	t.Cleanup(func() { splitFamilies = was })
}

// With a socket for each family both are served, the port is free again when
// the decoy stops, and one whose port is taken in either family is not ready.
func TestPacketDecoysServeBothFamiliesOrSayTheyCannot(t *testing.T) {
	if probe, err := net.ListenPacket("udp6", "[::1]:0"); err != nil {
		t.Skip("no IPv6 loopback")
	} else {
		probe.Close()
	}
	split(t, true)
	port, rec := udpEngine(t, "sip", "0.0.0.0")
	for _, host := range []string{"127.0.0.1", "::1"} {
		c, err := net.Dial("udp", net.JoinHostPort(host, port))
		if err != nil {
			t.Fatal(err)
		}
		got := ask(t, c, sipRequest("OPTIONS", ""))
		c.Close()
		if !strings.HasPrefix(got, "SIP/2.0 200 OK") {
			t.Fatalf("%s: %q", host, got)
		}
		if ev := rec.next(t); ev.Detail.Stream.Local != host {
			t.Fatalf("asked %s: the event says %q", host, ev.Detail.Stream.Local)
		}
	}
	for _, family := range []string{"udp4", "udp6"} {
		taken, err := net.ListenPacket(family, ":0")
		if err != nil {
			t.Fatal(err)
		}
		_, p, _ := net.SplitHostPort(taken.LocalAddr().String())
		if pcs, err := packetSockets(System{}, Socket{Address: "0.0.0.0:" + p, TTL: 64}); err == nil {
			for _, pc := range pcs {
				pc.Close()
			}
			t.Errorf("a port taken over %s passed for free", family)
		}
		taken.Close()
		pcs, err := packetSockets(System{}, Socket{Address: "0.0.0.0:" + p, TTL: 64}) // Nothing was left open.
		if err != nil {
			t.Fatalf("%s: %v", family, err)
		}
		for _, pc := range pcs {
			pc.Close()
		}
	}
}

func TestPacketDecoysAnswerOverIPv6(t *testing.T) {
	probe, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	probe.Close()
	port, rec := udpEngine(t, "sip", "::")
	c, err := net.Dial("udp6", "[::1]:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := ask(t, c, sipRequest("OPTIONS", "")); !strings.HasPrefix(got, "SIP/2.0 200 OK") {
		t.Fatalf("%q", got)
	}
	if ev := rec.next(t); ev.Detail.Stream.Local != "::1" {
		t.Fatalf("%q", ev.Detail.Stream.Local)
	}
}

func mustUDP(t *testing.T, addr string) *net.UDPAddr {
	t.Helper()
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// A phone sends OPTIONS, then REGISTER, then REGISTER with its sign-in, all
// within a second. Each is answered, and the sign-in is recorded; a repeat of
// it is not.
func TestPacketDecoysAnswerAndRecordAWholeSignIn(t *testing.T) {
	port, rec := udpEngine(t, "sip", "127.0.0.1")
	c, err := net.Dial("udp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	signIn := sipRequest("REGISTER", "Authorization: Digest username=\"4001\", realm=\"asterisk\"\r\n")
	for i, step := range []struct{ request, want string }{
		{sipRequest("OPTIONS", ""), "SIP/2.0 200 OK"},
		{sipRequest("REGISTER", ""), "SIP/2.0 401 Unauthorized"},
		{signIn, "SIP/2.0 403 Forbidden"},
		{signIn, "SIP/2.0 403 Forbidden"},
	} {
		if got := ask(t, c, step.request); !strings.HasPrefix(got, step.want) {
			t.Fatalf("step %d: %q, want %s", i, got, step.want)
		}
	}
	if ev := rec.next(t); ev.Detail.Credential != nil {
		t.Fatalf("the first event is the OPTIONS: %+v", ev.Detail.Credential)
	}
	if ev := rec.next(t); ev.Detail.Credential == nil || ev.Detail.Credential.Username != "4001" {
		t.Fatalf("the sign-in was not recorded: %+v", ev.Detail)
	}
	time.Sleep(100 * time.Millisecond)
	if n := rec.count(); n != 2 {
		t.Fatalf("%d events, want 2", n)
	}
}

// A forged sender cannot be sent more than packetAnswers answers in a fold,
// nor fill the spool with made-up sign-ins; how many were too many is known.
func TestPacketDecoysBoundAnswersAndEvents(t *testing.T) {
	m := packetMemory{}
	now := time.Now()
	answered, recorded := 0, 0
	for i := range 3000 {
		p := m.of("203.0.113.9", now.Add(time.Duration(i)*time.Millisecond))
		if p.answer() {
			answered++
		}
		if p.record("10.0.0.5", &wire.Detail{Credential: &wire.Credential{Method: "sip", Username: fmt.Sprint(i)}}) {
			recorded++
		}
	}
	if answered != packetAnswers || recorded != packetTries || m["203.0.113.9"].missed.Load() != int64(3000-packetTries) {
		t.Fatalf("%d answered, %d recorded", answered, recorded)
	}
	if p := m.of("203.0.113.9", now.Add(packetFold+time.Second)); !p.answer() {
		t.Fatal("still silent after the fold")
	}
	for i := range packetPeers + 10 {
		m.of(fmt.Sprint(i), now)
	}
	if len(m) > packetPeers {
		t.Fatalf("%d senders remembered", len(m))
	}
}

func TestControlMessages(t *testing.T) {
	for _, l := range []cmsgLayout{{8, 8}, {4, 4}} {
		oob := append(l.put(41, 50, bytes.Repeat([]byte{1}, 20)), l.put(0, 8, bytes.Repeat([]byte{2}, 12))...)
		var got []string
		l.each(oob, func(level, kind int, body []byte) { got = append(got, fmt.Sprint(level, kind, len(body), body[0])) })
		if strings.Join(got, ";") != "41 50 20 1;0 8 12 2" {
			t.Fatalf("%+v: %v", l, got)
		}
		for i := range oob { // Cut anywhere: no panic.
			l.each(oob[:i], func(int, int, []byte) {})
		}
		bad := append([]byte(nil), oob...)
		binary.NativeEndian.PutUint32(bad, 0xffffffff)
		l.each(bad, func(int, int, []byte) { t.Fatal("a length past the end was read") })
	}
	for _, a := range []string{"10.0.0.7", "2001:db8::7"} {
		from := netip.MustParseAddr(a)
		if runtime.GOOS == "linux" || runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
			if got := askedOf(sourceControl(asked{from: from})); got.from != from {
				t.Fatalf("%s read back as %s", a, got.from)
			}
		}
	}
	if (asked{from: netip.MustParseAddr("224.0.1.75")}).valid() || (asked{}).valid() {
		t.Fatal("a multicast or missing address is not one to answer from")
	}
}

// The way round a refusal: an answer from a socket bound to the address that
// was asked, on the decoy's port, reaches a client that takes one from nowhere
// else. Linux allows it only when the decoy's socket is not in the way, so the
// decoy here has another address.
func TestAnAnswerFromASocketOfItsOwn(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("one loopback address")
	}
	decoy, err := net.ListenUDP("udp4", mustUDP(t, "127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	defer decoy.Close()
	port := decoy.LocalAddr().(*net.UDPAddr).Port
	c, err := net.DialUDP("udp4", mustUDP(t, "127.0.0.1:0"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	from := netip.MustParseAddr("127.0.0.2")
	if err := writeBound(decoy, []byte("hello"), c.LocalAddr().(*net.UDPAddr), asked{to: from, from: from}, 128); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if n, err := c.Read(buf); err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("%q, %v", buf[:n], err)
	}
}
