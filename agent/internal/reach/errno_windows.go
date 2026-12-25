package reach

import "syscall"

// Winsock's own numbers: Go's syscall.ECONNREFUSED and the like are made up on
// Windows, and no connection ever fails with them.
var (
	refusals = []error{syscall.Errno(10061)}                                             // WSAECONNREFUSED
	noRoutes = []error{syscall.Errno(10065), syscall.Errno(10051), syscall.Errno(10050)} // WSAEHOSTUNREACH, WSAENETUNREACH, WSAENETDOWN
	forbids  = []error{syscall.Errno(10013)}                                             // WSAEACCES, of the Windows firewall
	silences = []error{syscall.Errno(10060)}                                             // WSAETIMEDOUT
)
