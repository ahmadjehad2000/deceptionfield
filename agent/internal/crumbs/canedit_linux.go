package crumbs

import "syscall"

// CanEdit is whether this agent may write in users' profiles. A service
// limited to its decoys sees home folders read-only, so it does not offer to
// (linuxsvc.Options.Profiles allows it).
func CanEdit() bool {
	const write = 2
	return syscall.Access("/root", write) != syscall.EROFS || syscall.Access("/home", write) != syscall.EROFS
}
