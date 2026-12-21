package pcap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// frame builds an Ethernet frame: IPv4 or IPv6, TCP or UDP, with the payload.
func frame(src, dst netip.AddrPort, proto uint8, payload []byte, fragment bool) []byte {
	var f bytes.Buffer
	f.Write(make([]byte, 12)) // MACs.
	transport := make([]byte, 0, 20+len(payload))
	ports := make([]byte, 4)
	binary.BigEndian.PutUint16(ports, src.Port())
	binary.BigEndian.PutUint16(ports[2:], dst.Port())
	transport = append(transport, ports...)
	if proto == protoTCP {
		transport = append(transport, make([]byte, 8)...)
		transport = append(transport, 5<<4, 0x18) // Header length 20, PSH ACK.
		transport = append(transport, make([]byte, 6)...)
	} else {
		transport = append(transport, 0, byte(8+len(payload)), 0, 0)
	}
	transport = append(transport, payload...)
	if src.Addr().Is4() {
		binary.Write(&f, binary.BigEndian, uint16(etherIPv4))
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(transport)))
		if fragment {
			binary.BigEndian.PutUint16(ip[6:], 0x0010) // Offset 16 * 8.
		}
		ip[8], ip[9] = 64, proto
		s, d := src.Addr().As4(), dst.Addr().As4()
		copy(ip[12:], s[:])
		copy(ip[16:], d[:])
		f.Write(ip)
	} else {
		binary.Write(&f, binary.BigEndian, uint16(etherIPv6))
		ip := make([]byte, 40)
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:], uint16(len(transport)))
		ip[6], ip[7] = proto, 64
		s, d := src.Addr().As16(), dst.Addr().As16()
		copy(ip[8:], s[:])
		copy(ip[24:], d[:])
		f.Write(ip)
	}
	f.Write(transport)
	return f.Bytes()
}

var (
	peer    = netip.MustParseAddrPort("203.0.113.9:51515")
	decoy   = netip.MustParseAddrPort("10.0.0.5:445")
	peer6   = netip.MustParseAddrPort("[2001:db8::9]:51516")
	decoy6  = netip.MustParseAddrPort("[2001:db8::5]:3389")
	elsewhr = netip.MustParseAddrPort("10.0.0.5:22")
)

func TestFilterPassesOnlyDecoyPortsAndFirstFragments(t *testing.T) {
	prog, err := Filter([]uint16{445, 3389}, 96)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		pkt  []byte
		keep uint32
	}{
		{"ipv4 tcp to a decoy port", frame(peer, decoy, protoTCP, []byte("hello"), false), 96},
		{"ipv4 tcp from a decoy port", frame(decoy, peer, protoTCP, []byte("hi"), false), 96},
		{"ipv4 udp to a decoy port", frame(peer, decoy, protoUDP, []byte("x"), false), 96},
		{"ipv6 tcp to a decoy port", frame(peer6, decoy6, protoTCP, []byte("x"), false), 96},
		{"ipv4 to another port", frame(peer, elsewhr, protoTCP, []byte("ssh"), false), 0},
		{"ipv4 later fragment", frame(peer, decoy, protoTCP, []byte("x"), true), 0},
		{"icmp", func() []byte { f := frame(peer, decoy, protoTCP, nil, false); f[23] = 1; return f }(), 0},
		{"arp", append(append(make([]byte, 12), 0x08, 0x06), make([]byte, 28)...), 0},
		{"runt", []byte{1, 2, 3}, 0},
	}
	for _, c := range cases {
		if got := Run(prog, c.pkt); got != c.keep {
			t.Errorf("%s: kept %d, want %d", c.name, got, c.keep)
		}
	}
	if _, err := Filter(nil, 96); err == nil {
		t.Error("an empty port list was accepted")
	}
	many := make([]uint16, MaxPorts)
	for i := range many {
		many[i] = uint16(1000 + i)
	}
	if prog, err := Filter(many, 65535); err != nil || Run(prog, frame(peer, netip.AddrPortFrom(decoy.Addr(), 1063), protoTCP, nil, false)) == 0 {
		t.Fatalf("%d ports: %v", MaxPorts, err)
	}
}

func packet(t *testing.T, at time.Time, src, dst netip.AddrPort, body string) Packet {
	t.Helper()
	data := frame(src, dst, protoTCP, []byte(body), false)
	p, ok := NewPacket(at, data, len(data))
	if !ok {
		t.Fatal("not a packet")
	}
	return p
}

func TestRingKeepsTheNewestAndSlicesOneConversation(t *testing.T) {
	first := packet(t, t0, peer, decoy, "a")
	r := NewRing(len(first.Data) * 3)
	r.Add(first)
	r.Add(packet(t, t0.Add(time.Second), decoy, peer, "b"))
	r.Add(packet(t, t0.Add(2*time.Second), netip.MustParseAddrPort("198.51.100.1:4000"), decoy, "c"))
	r.Add(packet(t, t0.Add(3*time.Second), peer, decoy, "d")) // Pushes out the first.
	if r.Bytes() > len(first.Data)*3 {
		t.Fatalf("ring holds %d bytes", r.Bytes())
	}
	got := r.Slice(peer.Addr(), 445, t0, t0.Add(10*time.Second))
	if len(got) != 2 || got[0].At != t0.Add(time.Second) || got[1].At != t0.Add(3*time.Second) {
		t.Fatalf("slice %+v", got)
	}
	if len(r.Slice(peer.Addr(), 445, t0.Add(2*time.Second), t0.Add(2500*time.Millisecond))) != 0 {
		t.Fatal("window not applied")
	}
	if len(r.Slice(peer.Addr(), 22, t0, t0.Add(10*time.Second))) != 0 {
		t.Fatal("another port matched")
	}
}

func TestPcapngRoundTrip(t *testing.T) {
	in := []Packet{packet(t, t0, peer, decoy, "GET / HTTP/1.0"), packet(t, t0.Add(1500*time.Microsecond), decoy, peer, "ok")}
	data := Write(in, 65535)
	if binary.LittleEndian.Uint32(data) != blockSHB || len(data)%4 != 0 {
		t.Fatalf("not a pcapng section: % x", data[:8])
	}
	out, err := Read(bytes.NewReader(data))
	if err != nil || len(out) != 2 {
		t.Fatalf("read %d packets: %v", len(out), err)
	}
	for i := range in {
		if !out[i].At.Equal(in[i].At) || !bytes.Equal(out[i].Data, in[i].Data) || out[i].Src != in[i].Src {
			t.Fatalf("packet %d: %+v", i, out[i])
		}
	}
	if _, err := Read(bytes.NewReader(data[:len(data)-3])); err == nil {
		t.Fatal("a truncated file read cleanly")
	}
}

// section is a pcapng section of one interface of link type link whose
// description carries options, and one packet of ticks and frame.
func section(link uint16, options []byte, ticks uint64, frame []byte) []byte {
	var out, body bytes.Buffer
	binary.Write(&body, binary.LittleEndian, uint32(magic))
	binary.Write(&body, binary.LittleEndian, uint16(1))
	binary.Write(&body, binary.LittleEndian, uint16(0))
	binary.Write(&body, binary.LittleEndian, int64(-1))
	block(&out, blockSHB, body.Bytes())
	body.Reset()
	binary.Write(&body, binary.LittleEndian, link)
	binary.Write(&body, binary.LittleEndian, uint16(0))
	binary.Write(&body, binary.LittleEndian, uint32(65535))
	body.Write(options)
	block(&out, blockIDB, body.Bytes())
	body.Reset()
	binary.Write(&body, binary.LittleEndian, uint32(0))
	binary.Write(&body, binary.LittleEndian, uint32(ticks>>32))
	binary.Write(&body, binary.LittleEndian, uint32(ticks))
	binary.Write(&body, binary.LittleEndian, uint32(len(frame)))
	binary.Write(&body, binary.LittleEndian, uint32(len(frame)))
	body.Write(frame)
	body.Write(make([]byte, pad4(len(frame))-len(frame)))
	block(&out, blockEPB, body.Bytes())
	return out.Bytes()
}

// tsresolOption is an if_tsresol option of value v, then the end of options.
func tsresolOption(v byte) []byte {
	return []byte{9, 0, 1, 0, v, 0, 0, 0, 0, 0, 0, 0}
}

// pktmon's etl2pcap output need not be Ethernet in microseconds: each
// interface's timestamps are read at its own resolution, and packets of bare
// IP or BSD loopback interfaces are read as Ethernet frames (CI-002).
func TestPcapngReadsEveryResolutionAndIPLinkTypes(t *testing.T) {
	eth := packet(t, t0, peer, decoy, "GET / HTTP/1.0").Data
	ip := eth[14:]
	at := time.Date(2026, 12, 21, 22, 16, 43, 123456700, time.UTC)
	null := append([]byte{2, 0, 0, 0}, ip...) // AF_INET, host order.
	cases := []struct {
		name    string
		link    uint16
		options []byte
		ticks   uint64
		frame   []byte
		want    time.Time
	}{
		{"microseconds by default", LinkEthernet, nil, uint64(at.UnixMicro()), eth, at.Truncate(time.Microsecond)},
		{"100 ns ticks", LinkEthernet, tsresolOption(7), uint64(at.UnixNano() / 100), eth, at},
		{"nanoseconds", LinkEthernet, tsresolOption(9), uint64(at.UnixNano()), eth, at},
		{"milliseconds", LinkEthernet, tsresolOption(3), uint64(at.UnixMilli()), eth, at.Truncate(time.Millisecond)},
		{"picoseconds", LinkEthernet, tsresolOption(12), 5_000_000_123_456, eth, time.Unix(5, 123).UTC()}, // 2^64 ps is 213 days.
		{"2^-20 s ticks", LinkEthernet, tsresolOption(0x80 | 20), uint64(at.Unix())<<20 | 1<<19, eth,
			time.Unix(at.Unix(), 500000000).UTC()},
		{"bare IP", linkRaw, nil, uint64(at.UnixMicro()), ip, at.Truncate(time.Microsecond)},
		{"IPv4", linkIPv4, nil, uint64(at.UnixMicro()), ip, at.Truncate(time.Microsecond)},
		{"BSD loopback", linkNull, nil, uint64(at.UnixMicro()), null, at.Truncate(time.Microsecond)},
	}
	for _, c := range cases {
		out, err := Read(bytes.NewReader(section(c.link, c.options, c.ticks, c.frame)))
		if err != nil || len(out) != 1 {
			t.Fatalf("%s: read %d packets: %v", c.name, len(out), err)
		}
		if !out[0].At.Equal(c.want) || out[0].Src != peer || out[0].Dst != decoy || !bytes.Equal(out[0].Data[14:], ip) {
			t.Fatalf("%s: %v %v->%v, want %v", c.name, out[0].At, out[0].Src, out[0].Dst, c.want)
		}
		// Write keeps microseconds, the resolution an upload is sent in.
		again, _ := Read(bytes.NewReader(Write(out, 65535)))
		if len(again) != 1 || !again[0].At.Equal(out[0].At.Truncate(time.Microsecond)) {
			t.Fatalf("%s: does not survive a round trip", c.name)
		}
	}
	if out, _ := Read(bytes.NewReader(section(105, nil, 1, eth))); len(out) != 0 { // 802.11.
		t.Fatalf("a packet of an unknown link type was read: %+v", out)
	}
}

type fakeBackend struct {
	deliver func(Packet)
	started int
	stopped int
	ports   []uint16
}

func (f *fakeBackend) Name() string { return "fake" }
func (f *fakeBackend) Start(ports []uint16, _ uint32, _ int, d func(Packet)) error {
	f.started++
	f.ports, f.deliver = ports, d
	return nil
}
func (f *fakeBackend) Stats() (uint64, uint64) { return 7, 1 }
func (f *fakeBackend) Stop() error             { f.stopped++; return nil }

func TestCaptureStartsOnlyWhenOnAndRestartsWhenPortsChange(t *testing.T) {
	fb := &fakeBackend{}
	c := NewWith(func() (Backend, error) { return fb, nil }, func() (string, bool, error) { return "fake", true, nil })
	on := Settings{Enabled: true, Snaplen: 65535, RingMB: 1, Before: 30 * time.Second, After: 60 * time.Second}
	c.Apply(Settings{}, []uint16{445})
	if fb.started != 0 || c.Status().State != "off" {
		t.Fatal("started while off")
	}
	c.Apply(on, nil)
	if fb.started != 0 {
		t.Fatal("started with no decoy port")
	}
	c.Apply(on, []uint16{445})
	c.Apply(on, []uint16{445})
	if fb.started != 1 || c.Status().State != "capturing" {
		t.Fatalf("started %d times, state %s", fb.started, c.Status().State)
	}
	fb.deliver(packet(t, t0, peer, decoy, "hello"))
	fb.deliver(packet(t, t0.Add(90*time.Second), peer, decoy, "too late"))
	data, n, err := c.Slice(peer.Addr(), 445, t0.Add(10*time.Second))
	if err != nil || n != 1 {
		t.Fatalf("slice %d packets: %v", n, err)
	}
	if got, _ := Read(bytes.NewReader(data)); len(got) != 1 {
		t.Fatal("the slice does not read back")
	}
	st := c.Status()
	if st.Packets != 7 || st.Dropped != 1 || st.RingBytes == 0 || st.Backend != "fake" {
		t.Fatalf("status %+v", st)
	}
	c.Apply(on, []uint16{445, 3389})
	if fb.started != 2 || fb.stopped != 1 {
		t.Fatalf("restart: started %d stopped %d", fb.started, fb.stopped)
	}
	c.Stop()
	if fb.stopped != 2 || c.Status().State != "off" {
		t.Fatal("not stopped")
	}
	if data, n, _ := c.Slice(peer.Addr(), 445, t0); data != nil || n != 0 {
		t.Fatal("sliced while off")
	}
}

func TestUnavailableBackendIsReported(t *testing.T) {
	c := NewWith(func() (Backend, error) { return nil, ErrNoBackend }, func() (string, bool, error) { return "none", false, ErrNoBackend })
	c.Apply(Settings{Enabled: true, Snaplen: 100, RingMB: 1}, []uint16{80})
	st := c.Status()
	if st.State != "unavailable" || st.Available || st.LastError == "" {
		t.Fatalf("status %+v", st)
	}
}

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }

func TestNeighbourFilter(t *testing.T) {
	prog := NeighbourFilter()
	eth := func(kind uint16, body ...byte) []byte {
		f := make([]byte, 14, 14+len(body))
		f[12], f[13] = byte(kind>>8), byte(kind)
		return append(f, body...)
	}
	v6 := func(next, icmpType byte) []byte {
		ip := make([]byte, 40)
		ip[0], ip[6] = 0x60, next
		return eth(0x86dd, append(ip, icmpType, 0, 0, 0)...)
	}
	for _, c := range []struct {
		frame []byte
		pass  bool
	}{
		{eth(0x0806, make([]byte, 28)...), true},
		{v6(58, 135), true},
		{v6(58, 136), true},
		{v6(58, 128), false}, // echo request
		{v6(6, 135), false},
		{eth(0x0800, make([]byte, 40)...), false},
	} {
		if got := Run(prog, c.frame) != 0; got != c.pass {
			t.Errorf("%x: passed %v", c.frame[12:], got)
		}
	}
}
