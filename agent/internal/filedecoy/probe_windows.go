package filedecoy

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var procGetFileInformationByHandleEx = syscall.NewLazyDLL("kernel32.dll").NewProc("GetFileInformationByHandleEx")

// fileAttributeTagInfo is FILE_INFO_BY_HANDLE_CLASS FileAttributeTagInfo.
const fileAttributeTagInfo = 9

// openNoFollow opens the file itself, never a reparse point's target. A
// folder, or a reparse point that names another file (a symlink or
// junction), is refused on the handle. Other reparse points (cloud files,
// dedup) are the file's own storage and are accepted.
func openNoFollow(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil,
		syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT|syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err := checkPlain(h); err != nil {
		syscall.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// checkPlain refuses a folder or a name-surrogate reparse point.
func checkPlain(h syscall.Handle) error {
	var info struct {
		FileAttributes uint32
		ReparseTag     uint32
	}
	r, _, e := procGetFileInformationByHandleEx.Call(uintptr(h), fileAttributeTagInfo,
		uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	if r == 0 {
		return e
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return errNotRegular
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 && isNameSurrogate(info.ReparseTag) {
		return errNotRegular
	}
	return nil
}

// handleID is the open file's volume serial and file index.
func handleID(fh *os.File) (string, error) { return handleIdentity(syscall.Handle(fh.Fd())) }

// handleIdentity is handleID for a raw handle, which needs only
// FILE_READ_ATTRIBUTES.
func handleIdentity(h syscall.Handle) (string, error) {
	var d syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &d); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x:%x:%x", d.VolumeSerialNumber, d.FileIndexHigh, d.FileIndexLow), nil
}
