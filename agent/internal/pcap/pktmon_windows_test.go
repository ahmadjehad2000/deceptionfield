package pcap

import (
	"crypto/tls"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The real pktmon, end to end (CI-002, CI-004): started with a port filter,
// it records a TLS connection this host makes to the internet, and a slice
// stops it, converts its log with etl2pcap and reads the pcapng back. The
// packets must be that connection's, at the times they happened: a wrong
// timestamp resolution or link type would lose them. The traffic goes out
// through the network adapter because pktmon records nothing of a connection
// to the host's own addresses. Run alone, as pktmon is one session per host:
// CI's Windows step sets DF_PKTMON_E2E=1.
func TestPktmonRecordsRealTraffic(t *testing.T) {
	if os.Getenv("DF_PKTMON_E2E") != "1" {
		t.Skip("run alone in CI's Windows step (DF_PKTMON_E2E=1): pktmon is one session per host")
	}
	exe, ok := pktmonPath()
	if !ok {
		t.Fatal("no PktMon.exe on this host")
	}
	p := &pktmon{exe: exe, dir: filepath.Join(t.TempDir(), "pktmon")}
	if err := p.Start([]uint16{443}, 65535, 8<<20, nil); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()

	before := time.Now()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}, "tcp4", "github.com:443",
		&tls.Config{ServerName: "github.com"})
	if err != nil {
		t.Fatalf("no connection out to github.com:443: %v", err)
	}
	local := netip.MustParseAddrPort(conn.LocalAddr().String())
	remote := netip.MustParseAddrPort(conn.RemoteAddr().String())
	conn.Close()
	time.Sleep(time.Second)
	after := time.Now()

	packets, err := p.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var ours []Packet
	for _, pk := range packets {
		if (pk.Src == local && pk.Dst == remote) || (pk.Src == remote && pk.Dst == local) {
			ours = append(ours, pk)
		}
	}
	if len(ours) < 3 {
		t.Fatalf("%d of %d packets are the connection %v <-> %v: %+v", len(ours), len(packets), local, remote, packets)
	}
	for _, pk := range ours {
		if pk.At.Before(before.Add(-2*time.Second)) || pk.At.After(after.Add(2*time.Second)) {
			t.Fatalf("a packet dated %v, outside %v..%v: the timestamps are misread", pk.At, before, after)
		}
	}
	t.Logf("pktmon recorded %d packets of the connection (%d in the slice)", len(ours), len(packets))

	// The session is running again after a slice, and a second slice works.
	if _, err := p.Snapshot(); err != nil {
		t.Fatalf("a second slice: %v", err)
	}
}
