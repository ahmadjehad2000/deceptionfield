package listener

import (
	"strconv"
	"syscall"
)

var cmsg = cmsgLayout{size: strconv.IntSize / 8, align: strconv.IntSize / 8}

// struct in_pktinfo here is the address in the header, then the interface;
// the same address is the one to answer from.
const (
	levelIP, levelIPv6     = syscall.IPPROTO_IP, syscall.IPPROTO_IPV6
	ipPktinfo, ipv6Pktinfo = 19, 19
	v4InfoSize             = 8
	v4From, v4To           = 0, 0
)

// askWhere makes a socket say where each datagram was sent; an error on the
// family it is not is ignored.
func askWhere(fd uintptr) {
	syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, ipPktinfo, 1)
	syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, ipv6Pktinfo, 1)
}
