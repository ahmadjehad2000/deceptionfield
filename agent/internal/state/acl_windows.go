//go:build windows

package state

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// On Windows the state directory is protected by its DACL, not mode bits:
// %ProgramData% lets every local user read new folders and create their own.
//
//   - The directory gets a protected DACL (nothing inherited from the parent)
//     granting full control to SYSTEM and BUILTIN\Administrators, plus, when
//     the process is not elevated, the account running the agent. Its files
//     and the spool inherit it. An elevated process also makes Administrators
//     the owner.
//   - A new directory is created with that DACL in place, so there is no
//     window in which another user can plant a file in it. A missing parent
//     (for the default location, %ProgramData%\Deceptionfield) is created the
//     same way.
//   - Nothing is followed: the directory, its parent and every entry below it
//     are opened with FILE_FLAG_OPEN_REPARSE_POINT, and a reparse point
//     (junction, symbolic link, mount point) is refused. Owner and DACL are
//     read and set through the handle, so the object checked is the object
//     changed.
//   - The directory, its immediate parent and every entry below the directory
//     must be owned by SYSTEM, Administrators or the account running the
//     agent: anyone else could have created them to read or rewrite what the
//     agent stores there. A file with more than one hard link is refused too:
//     the DACL change would reach the file's other names. The parent may also
//     be owned by TrustedInstaller, which owns volume roots such as C:\.

const (
	sidSystem         = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"
	// NT SERVICE\TrustedInstaller owns volume roots such as C:\; trusted as a parent only.
	sidTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

	seFileObject                     = 1
	ownerSecurityInformation         = 0x00000001
	daclSecurityInformation          = 0x00000004
	protectedDaclSecurityInformation = 0x80000000
	sddlRevision1                    = 1

	readControl = 0x00020000
	writeDAC    = 0x00040000
	writeOwner  = 0x00080000
)

var (
	advapi32                     = syscall.NewLazyDLL("advapi32.dll")
	procConvertStringSDToSD      = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescriptorDcl = advapi32.NewProc("GetSecurityDescriptorDacl")
	procGetNamedSecurityInfo     = advapi32.NewProc("GetNamedSecurityInfoW")
	procSetNamedSecurityInfo     = advapi32.NewProc("SetNamedSecurityInfoW")
	procGetSecurityInfo          = advapi32.NewProc("GetSecurityInfo")
	procSetSecurityInfo          = advapi32.NewProc("SetSecurityInfo")
)

// identity is the account the process runs as and whether it is elevated.
type identity struct {
	user     string // SID string
	elevated bool
}

func currentIdentity() (identity, error) {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return identity{}, err
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return identity{}, err
	}
	user, err := tu.User.Sid.String()
	if err != nil {
		return identity{}, err
	}
	var elevation, n uint32
	if err := syscall.GetTokenInformation(tok, syscall.TokenElevation, (*byte)(unsafe.Pointer(&elevation)), 4, &n); err != nil {
		return identity{}, err
	}
	return identity{user: user, elevated: elevation != 0 || user == sidSystem}, nil
}

// sddl is the DACL the state directory gets.
func (id identity) sddl() string {
	d := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	if !id.elevated {
		d += "(A;OICI;FA;;;" + id.user + ")"
	}
	return d
}

// trusts reports whether an object owned by owner may hold the agent's state.
func (id identity) trusts(owner string) bool {
	return owner == sidSystem || owner == sidAdministrators || owner == id.user
}

// check is the rule applied to the state directory, its parent and every
// entry below it: no reparse point, a trusted owner, and for files a single
// hard link.
func (id identity) check(path, owner string, attrs, links uint32) error {
	if attrs&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("state: %s is a reparse point (a junction or link) and is not followed; "+
			"another user may have planted it to redirect the agent: remove it and enrol again", path)
	}
	if !id.trusts(owner) {
		return fmt.Errorf("state: %s is owned by %s, not by SYSTEM, Administrators or the account running the agent; "+
			"another user may have created it to read or alter the agent's state: remove it and enrol again", path, owner)
	}
	if attrs&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 && links > 1 {
		return fmt.Errorf("state: %s has %d hard links; another user may have linked it in from elsewhere: remove it and enrol again", path, links)
	}
	return nil
}

// protectDir restricts dir as described above; with create, a missing dir is
// created, otherwise it is an error.
func protectDir(dir string, create bool) error {
	id, err := currentIdentity()
	if err != nil {
		return fmt.Errorf("state: read process token: %w", err)
	}
	sd, err := securityDescriptor(id.sddl())
	if err != nil {
		return fmt.Errorf("state: build security descriptor: %w", err)
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	if dir, err = filepath.Abs(dir); err != nil {
		return err
	}
	_, err = os.Lstat(dir)
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !(missing && create) {
		return err
	}
	if err := id.checkParent(filepath.Dir(dir), sd, create); err != nil {
		return err
	}
	if missing {
		// Created with the DACL in place; if someone created it in between,
		// it is checked below like any existing directory.
		if err := createDir(dir, sd); err != nil {
			return err
		}
	}
	return id.protect(dir, sd)
}

// checkParent refuses a parent that is a reparse point or owned by an
// untrusted SID; with create, a missing parent is created with sd (and, when
// elevated, owned by Administrators, so a later run as SYSTEM trusts it).
func (id identity) checkParent(parent string, sd uintptr, create bool) error {
	created := false
	if _, err := os.Lstat(parent); create && errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(parent), 0o755); err != nil {
			return err
		}
		if err := createDir(parent, sd); err != nil {
			return err
		}
		created = true
	}
	h, fi, err := openNoFollow(parent, readControl)
	if err != nil {
		return fmt.Errorf("state: open parent %s: %w", parent, err)
	}
	defer syscall.CloseHandle(h)
	owner, err := ownerByHandle(h)
	if err != nil {
		return fmt.Errorf("state: read owner of %s: %w", parent, err)
	}
	if err := id.checkParentRule(parent, owner, fi.FileAttributes); err != nil {
		return err
	}
	if created && id.elevated {
		_ = setOwnerAdministrators(parent, fi) // best effort, as for the directory itself
	}
	return nil
}

// checkParentRule is check for the immediate parent, which may also be a
// volume root owned by TrustedInstaller.
func (id identity) checkParentRule(path, owner string, attrs uint32) error {
	if owner == sidTrustedInstaller {
		owner = sidSystem
	}
	return id.check(path, owner, attrs, 1)
}

// protect checks dir and everything in it, then applies sd's DACL through a
// handle that does not follow reparse points.
func (id identity) protect(dir string, sd uintptr) error {
	h, fi, err := openNoFollow(dir, readControl|writeDAC)
	if err != nil {
		return fmt.Errorf("state: open %s: %w", dir, err)
	}
	defer syscall.CloseHandle(h)
	owner, err := ownerByHandle(h)
	if err != nil {
		return fmt.Errorf("state: read owner of %s: %w", dir, err)
	}
	if err := id.check(dir, owner, fi.FileAttributes, 1); err != nil {
		return err
	}
	if fi.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("state: %s is not a directory", dir)
	}
	if err := id.walk(dir); err != nil {
		return err
	}
	dacl, err := daclOfSD(sd)
	if err != nil {
		return err
	}
	// SetSecurityInfo propagates the inheritable ACEs to what is below.
	if r, _, _ := procSetSecurityInfo.Call(uintptr(h), seFileObject, daclSecurityInformation|protectedDaclSecurityInformation, 0, 0, dacl, 0); r != 0 {
		return fmt.Errorf("state: restrict %s: %w", dir, syscall.Errno(r))
	}
	// Anything planted while the DACL was being applied is refused too.
	if err := id.walk(dir); err != nil {
		return err
	}
	if id.elevated {
		_ = setOwnerAdministrators(dir, fi) // best effort; an elevated creator is trusted anyway
	}
	return nil
}

// walk applies check to every entry below dir, recursing into directories
// but never through a reparse point.
func (id identity) walk(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("state: list %s: %w", dir, err)
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		h, fi, err := openNoFollow(p, readControl)
		if errors.Is(err, os.ErrNotExist) {
			continue // removed since listing, e.g. a temp file renamed into place
		}
		if err != nil {
			return fmt.Errorf("state: cannot inspect %s (%w): remove it and enrol again", p, err)
		}
		owner, err := ownerByHandle(h)
		syscall.CloseHandle(h)
		if err != nil {
			return fmt.Errorf("state: read owner of %s: %w", p, err)
		}
		if err := id.check(p, owner, fi.FileAttributes, fi.NumberOfLinks); err != nil {
			return err
		}
		if fi.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
			if err := id.walk(p); err != nil {
				return err
			}
		}
	}
	return nil
}

// openNoFollow opens path itself, never the target of a reparse point.
func openNoFollow(path string, access uint32) (syscall.Handle, syscall.ByHandleFileInformation, error) {
	var fi syscall.ByHandleFileInformation
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, fi, err
	}
	h, err := syscall.CreateFile(p, access, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil,
		syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, fi, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err := syscall.GetFileInformationByHandle(h, &fi); err != nil {
		syscall.CloseHandle(h)
		return 0, fi, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	return h, fi, nil
}

// createDir creates path with sd; an existing path is not an error.
func createDir(path string, sd uintptr) error {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := syscall.SecurityAttributes{Length: uint32(unsafe.Sizeof(syscall.SecurityAttributes{})), SecurityDescriptor: sd}
	if err := syscall.CreateDirectory(p, &sa); err != nil && err != syscall.ERROR_ALREADY_EXISTS {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return nil
}

// securityDescriptor parses sddl; the caller frees it with LocalFree.
func securityDescriptor(sddl string) (uintptr, error) {
	s, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return 0, err
	}
	var sd uintptr
	r, _, err := procConvertStringSDToSD.Call(uintptr(unsafe.Pointer(s)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0)
	if r == 0 {
		return 0, err
	}
	return sd, nil
}

// daclOfSD returns a pointer to sd's DACL, valid while sd is.
func daclOfSD(sd uintptr) (uintptr, error) {
	var present, defaulted int32
	var dacl uintptr
	r, _, err := procGetSecurityDescriptorDcl.Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted)))
	if r == 0 {
		return 0, err
	}
	return dacl, nil
}

// setOwnerAdministrators makes Administrators the owner of dir, through a
// second no-follow handle that must be the same directory as fi.
func setOwnerAdministrators(dir string, fi syscall.ByHandleFileInformation) error {
	sid, err := syscall.StringToSid(sidAdministrators)
	if err != nil {
		return err
	}
	h, fi2, err := openNoFollow(dir, writeOwner)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	if fi2.VolumeSerialNumber != fi.VolumeSerialNumber || fi2.FileIndexHigh != fi.FileIndexHigh || fi2.FileIndexLow != fi.FileIndexLow {
		return fmt.Errorf("state: %s changed while it was being protected", dir)
	}
	if r, _, _ := procSetSecurityInfo.Call(uintptr(h), seFileObject, ownerSecurityInformation, uintptr(unsafe.Pointer(sid)), 0, 0, 0); r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// ownerByHandle returns the SID string of h's owner.
func ownerByHandle(h syscall.Handle) (string, error) {
	var owner *syscall.SID
	var sd uintptr
	r, _, _ := procGetSecurityInfo.Call(uintptr(h), seFileObject, ownerSecurityInformation,
		uintptr(unsafe.Pointer(&owner)), 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	if r != 0 {
		return "", syscall.Errno(r)
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	return owner.String()
}

// ownerOf returns the SID string of path's owner (used by tests).
func ownerOf(path string) (string, error) {
	h, _, err := openNoFollow(path, readControl)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	return ownerByHandle(h)
}
