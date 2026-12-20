package pcap

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// Packet is one captured frame with what the slicer needs of it.
type Packet struct {
	At      time.Time
	Data    []byte // At most the snap length.
	Length  int    // The frame's length on the wire.
	Src     netip.AddrPort
	Dst     netip.AddrPort
	Proto   uint8
	Payload int // Offset of the transport payload in Data; 0 when unknown.
}

// Parse reads an Ethernet frame's addresses and ports; ok is false for
// anything the filter would not pass.
func Parse(data []byte) (src, dst netip.AddrPort, proto uint8, payload int, ok bool) {
	if len(data) < 14 {
		return
	}
	var ihl int
	var sa, da netip.Addr
	switch binary.BigEndian.Uint16(data[12:]) {
	case etherIPv4:
		if len(data) < 34 {
			return
		}
		ihl = int(data[14]&0xf) * 4
		proto = data[23]
		sa = netip.AddrFrom4([4]byte(data[26:30]))
		da = netip.AddrFrom4([4]byte(data[30:34]))
	case etherIPv6:
		if len(data) < 54 {
			return
		}
		ihl = 40
		proto = data[20]
		sa = netip.AddrFrom16([16]byte(data[22:38]))
		da = netip.AddrFrom16([16]byte(data[38:54]))
	default:
		return
	}
	at := 14 + ihl
	if (proto != protoTCP && proto != protoUDP) || len(data) < at+4 {
		return
	}
	src = netip.AddrPortFrom(sa, binary.BigEndian.Uint16(data[at:]))
	dst = netip.AddrPortFrom(da, binary.BigEndian.Uint16(data[at+2:]))
	switch {
	case proto == protoTCP && len(data) >= at+13:
		payload = at + int(data[at+12]>>4)*4
	case proto == protoUDP:
		payload = at + 8
	}
	if payload > len(data) {
		payload = len(data)
	}
	return src, dst, proto, payload, true
}

// NewPacket copies data into a Packet; ok is false when Parse refuses it.
func NewPacket(at time.Time, data []byte, length int) (Packet, bool) {
	src, dst, proto, payload, ok := Parse(data)
	if !ok {
		return Packet{}, false
	}
	return Packet{At: at, Data: append([]byte(nil), data...), Length: length, Src: src, Dst: dst, Proto: proto,
		Payload: payload}, true
}
