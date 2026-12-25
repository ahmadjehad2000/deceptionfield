//go:build !windows

package reach

import "syscall"

var (
	refusals = []error{syscall.ECONNREFUSED}
	noRoutes = []error{syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.ENETDOWN}
	forbids  = []error{syscall.EPERM, syscall.EACCES}
	silences = []error{syscall.ETIMEDOUT}
)
