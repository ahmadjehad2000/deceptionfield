//go:build !windows

package crumbs

import (
	"os"
	"syscall"
)

// noWait: opening a pipe somebody put in a file's place returns at once.
const noWait = syscall.O_NONBLOCK

func ownedBy(st os.FileInfo, uid int) bool {
	if uid < 0 {
		return true
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(sys.Uid) == uid
}

// theirs is whether the open file belongs to the user.
func theirs(_ *os.File, st os.FileInfo, uid int) bool { return ownedBy(st, uid) }

// owner is who a folder belongs to; -1 when that is not known.
func owner(path string) int {
	st, err := os.Stat(path)
	if err != nil {
		return -1
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(sys.Uid)
	}
	return -1
}
