//go:build linux || darwin || windows

package listener

import (
	"encoding/binary"
	"net/netip"
)

// askedOf reads the packet information from a datagram's control messages.
func askedOf(oob []byte) asked {
	var a asked
	cmsg.each(oob, func(level, kind int, body []byte) {
		switch {
		case level == levelIP && kind == ipPktinfo && len(body) >= v4InfoSize:
			a.to = netip.AddrFrom4([4]byte(body[v4To:]))
			a.from = netip.AddrFrom4([4]byte(body[v4From:]))
		case level == levelIPv6 && kind == ipv6Pktinfo && len(body) >= 20:
			a.to = netip.AddrFrom16([16]byte(body)).Unmap()
			a.from, a.zone = a.to, binary.NativeEndian.Uint32(body[16:])
		}
	})
	return a
}

// sourceControl is the control message that sends a datagram from a.from. The
// interface is left to the route, but for a link-local address, which means
// nothing without one.
func sourceControl(a asked) []byte {
	if a.from.Is4() {
		body := make([]byte, v4InfoSize)
		v4 := a.from.As4()
		copy(body[v4From:], v4[:])
		return cmsg.put(levelIP, ipPktinfo, body)
	}
	return v6Control(a)
}

func v6Control(a asked) []byte {
	body := make([]byte, 20)
	v6 := a.from.As16()
	copy(body, v6[:])
	if a.from.IsLinkLocalUnicast() && !a.from.Is4() {
		binary.NativeEndian.PutUint32(body[16:], a.zone)
	}
	return cmsg.put(levelIPv6, ipv6Pktinfo, body)
}
