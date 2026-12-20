//go:build linux || darwin

package filedecoy

import (
	"os"
	"syscall"
)

// ownLikeFolder gives name the owner and group of dir (as root only).
func ownLikeFolder(name, dir string) {
	if os.Geteuid() != 0 {
		return
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		os.Lchown(name, int(st.Uid), int(st.Gid))
	}
}
