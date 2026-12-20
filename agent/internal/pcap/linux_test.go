//go:build linux

package pcap

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// A real capture on loopback: only the decoy port's conversation is kept.
func TestAFPacketCapturesTheDecoyPortOnly(t *testing.T) {
	if _, ok, err := probe(); !ok {
		t.Skipf("no packet socket here: %v", err)
	}
	decoy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer decoy.Close()
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	port := uint16(decoy.Addr().(*net.TCPAddr).Port)
	for _, l := range []net.Listener{decoy, other} {
		go func(l net.Listener) {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				io.Copy(io.Discard, c)
				c.Close()
			}
		}(l)
	}
	c := New()
	c.Apply(Settings{Enabled: true, Snaplen: 65535, RingMB: 4, Before: time.Minute, After: time.Minute}, []uint16{port})
	defer c.Stop()
	if st := c.Status(); st.State != "capturing" {
		t.Fatalf("status %+v", st)
	}
	start := time.Now()
	for _, l := range []net.Listener{decoy, other} {
		conn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.Write([]byte("USER admin\r\n"))
		conn.Close()
	}
	var data []byte
	var n int
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		data, n, err = c.Slice(netip.MustParseAddr("127.0.0.1"), port, start)
		if n >= 3 {
			break
		}
	}
	if err != nil || n < 3 {
		t.Fatalf("captured %d packets of the decoy conversation: %v", n, err)
	}
	packets, _ := Read(bytesReader(data))
	for _, p := range packets {
		if p.Src.Port() != port && p.Dst.Port() != port {
			t.Fatalf("a packet of another port left the ring: %v -> %v", p.Src, p.Dst)
		}
	}
	otherPort := uint16(other.Addr().(*net.TCPAddr).Port)
	if _, n, _ := c.Slice(netip.MustParseAddr("127.0.0.1"), otherPort, start); n != 0 {
		t.Fatalf("the kernel filter let %d packets of another port through", n)
	}
}
