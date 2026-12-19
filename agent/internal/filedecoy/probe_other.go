//go:build !windows

package filedecoy

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openNoFollow opens path with O_NOFOLLOW, so a symlink is refused rather
// than followed, and O_NONBLOCK, so a FIFO opens at once instead of waiting
// for a writer. Anything but a regular file is refused on the handle.
func openNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, errNotRegular
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	fh := os.NewFile(uintptr(fd), path)
	fi, err := fh.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = errNotRegular
	}
	if err != nil {
		fh.Close()
		return nil, err
	}
	return fh, nil
}

// handleID is the open file's device and inode, from fstat.
func handleID(fh *os.File) (string, error) {
	fi, err := fh.Stat()
	if err != nil {
		return "", err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("filedecoy: no inode on this OS")
	}
	return statID(st), nil
}

// statID is a file's identity as the ledger records it: device and inode.
func statID(st *syscall.Stat_t) string { return fmt.Sprintf("%d:%d", st.Dev, st.Ino) }
