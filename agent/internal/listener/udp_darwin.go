package listener

import "syscall"

var cmsg = cmsgLayout{size: 4, align: 4}

// struct in_pktinfo: the interface, the local address to answer from, then
// the address in the header. The IPv6 options are RFC 3542's, which package
// syscall does not name here.
const (
	levelIP, levelIPv6     = syscall.IPPROTO_IP, syscall.IPPROTO_IPV6
	ipPktinfo, ipv6Pktinfo = syscall.IP_PKTINFO, 46
	ipv6RecvPktinfo        = 61
	v4InfoSize             = 12
	v4From, v4To           = 4, 8
)

// askWhere makes a socket say where each datagram was sent; an error on the
// family it is not is ignored.
func askWhere(fd uintptr) {
	syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1)
	syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6RecvPktinfo, 1)
}
