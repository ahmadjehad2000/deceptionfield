package listener

import (
	"encoding/binary"
	"net"
)

// An ARP packet for IPv4 over Ethernet (RFC 826), as an AF_PACKET datagram
// socket carries it: without the Ethernet header.
type arpPacket struct {
	op       uint16 // 1 request, 2 reply
	senderHW net.HardwareAddr
	senderIP net.IP
	targetHW net.HardwareAddr
	targetIP net.IP
}

const (
	arpRequest = 1
	arpReply   = 2
	arpLen     = 28
)

func (a arpPacket) bytes() []byte {
	b := []byte{0, 1, 8, 0, 6, 4} // Ethernet, IPv4, address lengths
	b = binary.BigEndian.AppendUint16(b, a.op)
	b = append(b, a.senderHW[:6]...)
	b = append(b, a.senderIP.To4()...)
	target := a.targetHW
	if target == nil {
		target = make(net.HardwareAddr, 6)
	}
	b = append(b, target[:6]...)
	return append(b, a.targetIP.To4()...)
}

func parseARP(b []byte) (arpPacket, bool) {
	if len(b) < arpLen || binary.BigEndian.Uint16(b) != 1 || binary.BigEndian.Uint16(b[2:]) != 0x0800 ||
		b[4] != 6 || b[5] != 4 {
		return arpPacket{}, false
	}
	return arpPacket{op: binary.BigEndian.Uint16(b[6:]),
		senderHW: net.HardwareAddr(append([]byte(nil), b[8:14]...)), senderIP: net.IP(append([]byte(nil), b[14:18]...)),
		targetHW: net.HardwareAddr(append([]byte(nil), b[18:24]...)), targetIP: net.IP(append([]byte(nil), b[24:28]...))}, true
}

// probe is an RFC 5227 probe for ip: a request from 0.0.0.0, so that no host
// updates its cache with an address not yet claimed.
func probe(mac net.HardwareAddr, ip net.IP) arpPacket {
	return arpPacket{op: arpRequest, senderHW: mac, senderIP: net.IPv4zero, targetIP: ip}
}

// announcement is a gratuitous request for ip from ip, which tells the LAN's
// caches where it now is.
func announcement(mac net.HardwareAddr, ip net.IP) arpPacket {
	return arpPacket{op: arpRequest, senderHW: mac, senderIP: ip, targetIP: ip}
}

// arpSeen is what an ARP packet from another host means for an address ip
// this agent holds or is probing for: that the other host uses it (conflict),
// wants it (a probe for it), or is looking for it (contact).
func arpSeen(a arpPacket, ip net.IP) string {
	switch {
	case a.senderIP.Equal(ip):
		return "conflict"
	case a.op == arpRequest && a.targetIP.Equal(ip) && a.senderIP.Equal(net.IPv4zero):
		return "wanted"
	case a.op == arpRequest && a.targetIP.Equal(ip):
		return "contact"
	}
	return ""
}
