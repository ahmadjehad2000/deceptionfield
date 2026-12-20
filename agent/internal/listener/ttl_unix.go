//go:build linux || darwin

package listener

import "syscall"

// setTTL sets the IPv4 TTL and IPv6 hop limit of a socket; a dual-stack
// socket takes both, and an error on the family it is not is ignored.
func setTTL(fd uintptr, ttl int) {
	syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
	syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, ttl)
}
