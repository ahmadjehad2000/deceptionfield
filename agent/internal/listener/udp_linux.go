package listener

import (
	"strconv"
	"syscall"
)

var cmsg = cmsgLayout{size: strconv.IntSize / 8, align: strconv.IntSize / 8}

// struct in_pktinfo: the interface, the local address to answer from, then
// the address in the header.
const (
	levelIP, levelIPv6     = syscall.IPPROTO_IP, syscall.IPPROTO_IPV6
	ipPktinfo, ipv6Pktinfo = syscall.IP_PKTINFO, syscall.IPV6_PKTINFO
	v4InfoSize             = 12
	v4From, v4To           = 4, 8
)

// askWhere makes a socket say where each datagram was sent; an error on the
// family it is not is ignored.
func askWhere(fd uintptr) {
	syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1)
	syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_RECVPKTINFO, 1)
}
