package crumbs

import (
	"os"
	"syscall"
)

const noWait = 0

// Windows profiles carry no numeric owner; the home folder's own permissions
// say who can write there.
func ownedBy(os.FileInfo, int) bool { return true }

// theirs is whether the open file is the user's own as far as Windows says
// it: a file with a second name (a hard link) may be a system file that the
// user only gave a name in their profile.
func theirs(f *os.File, _ os.FileInfo, _ int) bool {
	var info syscall.ByHandleFileInformation
	return syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info) == nil && info.NumberOfLinks == 1
}

func owner(string) int { return -1 }
