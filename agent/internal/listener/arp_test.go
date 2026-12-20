package listener

import (
	"net"
	"testing"
)

func TestARPRoundTripAndWhatItMeans(t *testing.T) {
	mac, _ := net.ParseMAC("02:42:ac:11:00:07")
	ip := net.IPv4(10, 213, 0, 200)
	for _, a := range []arpPacket{probe(mac, ip), announcement(mac, ip)} {
		b := a.bytes()
		got, ok := parseARP(b)
		if !ok || len(b) != arpLen || got.op != arpRequest || !got.targetIP.Equal(ip) || got.senderHW.String() != mac.String() {
			t.Fatalf("%+v", got)
		}
	}
	other := net.IPv4(10, 213, 0, 2)
	cases := map[string]arpPacket{
		"conflict": {op: arpReply, senderHW: mac, senderIP: ip, targetIP: other},
		"wanted":   probe(mac, ip),
		"contact":  {op: arpRequest, senderHW: mac, senderIP: other, targetIP: ip},
		"":         {op: arpRequest, senderHW: mac, senderIP: other, targetIP: net.IPv4(10, 213, 0, 1)},
	}
	for want, a := range cases {
		if got := arpSeen(a, ip); got != want {
			t.Fatalf("%q: got %q", want, got)
		}
	}
	if arpSeen(announcement(mac, ip), ip) != "conflict" {
		t.Fatal("someone else announcing the address takes it")
	}
	if _, ok := parseARP([]byte{0, 1, 8, 0, 6}); ok {
		t.Fatal("short")
	}
}
