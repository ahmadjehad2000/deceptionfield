//go:build windows

package crumbs

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	advapi32          = syscall.NewLazyDLL("advapi32.dll")
	procRegCreateKey  = advapi32.NewProc("RegCreateKeyExW")
	procRegSetValue   = advapi32.NewProc("RegSetValueExW")
	procRegDeleteKey  = advapi32.NewProc("RegDeleteKeyW")
	profileListPath   = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
	skippedProfileDir = map[string]bool{"public": true, "default": true, "default user": true, "all users": true}
)

// Profiles are the local and domain users with a profile folder: the
// ProfileList entries whose SID is a user's (S-1-5-21-...) and whose folder
// exists. Ownership is left to the folder's inherited permissions.
func Profiles() []Profile {
	var list syscall.Handle
	p, _ := syscall.UTF16PtrFromString(profileListPath)
	if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, p, 0, syscall.KEY_READ, &list) != nil {
		return nil
	}
	defer syscall.RegCloseKey(list)
	var out []Profile
	for i := uint32(0); ; i++ {
		buf := make([]uint16, 256)
		n := uint32(len(buf))
		if syscall.RegEnumKeyEx(list, i, &buf[0], &n, nil, nil, nil, nil) != nil {
			break
		}
		sid := syscall.UTF16ToString(buf[:n])
		if !strings.HasPrefix(sid, "S-1-5-21-") {
			continue
		}
		home := profilePath(list, sid)
		if home == "" || skippedProfileDir[strings.ToLower(filepath.Base(home))] {
			continue
		}
		if st, err := os.Stat(home); err != nil || !st.IsDir() {
			continue
		}
		out = append(out, Profile{Name: accountName(sid, home), Home: home, UID: -1, GID: -1, SID: sid})
	}
	return out
}

// accountName is the user's own name; the profile folder's when Windows does
// not know the SID any more (a removed domain account).
func accountName(sid, home string) string {
	if parsed, err := syscall.StringToSid(sid); err == nil {
		if account, _, _, err := parsed.LookupAccount(""); err == nil && account != "" {
			return account
		}
	}
	return filepath.Base(home)
}

func profilePath(list syscall.Handle, sid string) string {
	var k syscall.Handle
	p, _ := syscall.UTF16PtrFromString(sid)
	if syscall.RegOpenKeyEx(list, p, 0, syscall.KEY_READ, &k) != nil {
		return ""
	}
	defer syscall.RegCloseKey(k)
	name, _ := syscall.UTF16PtrFromString("ProfileImagePath")
	buf := make([]uint16, 520)
	n := uint32(len(buf) * 2)
	var typ uint32
	if syscall.RegQueryValueEx(k, name, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &n) != nil {
		return ""
	}
	raw := syscall.UTF16ToString(buf)
	if typ == syscall.REG_EXPAND_SZ {
		raw = os.ExpandEnv(strings.ReplaceAll(raw, "%SystemDrive%", os.Getenv("SystemDrive")))
	}
	return raw
}

// WindowsRegistry edits HKEY_USERS\<sid>.
type WindowsRegistry struct{}

func open(sid, path string, access uint32) (syscall.Handle, error) {
	var k syscall.Handle
	full := sid
	if path != "" {
		full += `\` + path
	}
	p, err := syscall.UTF16PtrFromString(full)
	if err != nil {
		return 0, err
	}
	err = syscall.RegOpenKeyEx(syscall.HKEY_USERS, p, 0, access, &k)
	return k, err
}

func (WindowsRegistry) Loaded(sid string) bool {
	k, err := open(sid, "", syscall.KEY_READ)
	if err != nil {
		return false
	}
	syscall.RegCloseKey(k)
	return true
}

func (WindowsRegistry) Exists(sid, path string) (bool, error) {
	k, err := open(sid, path, syscall.KEY_READ)
	if err == syscall.ERROR_FILE_NOT_FOUND {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	syscall.RegCloseKey(k)
	return true, nil
}

func (WindowsRegistry) Create(sid, path string) error {
	parent, name := path[:max(0, strings.LastIndex(path, `\`))], path[strings.LastIndex(path, `\`)+1:]
	k, err := open(sid, parent, syscall.KEY_CREATE_SUB_KEY)
	if err != nil {
		return err
	}
	defer syscall.RegCloseKey(k)
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var created syscall.Handle
	var disposition uint32
	r, _, _ := procRegCreateKey.Call(uintptr(k), uintptr(unsafe.Pointer(p)), 0, 0, 0,
		uintptr(syscall.KEY_ALL_ACCESS), 0, uintptr(unsafe.Pointer(&created)), uintptr(unsafe.Pointer(&disposition)))
	if r != 0 {
		return syscall.Errno(r)
	}
	syscall.RegCloseKey(created)
	return nil
}

func setValue(sid, path, name string, typ uint32, data []byte) error {
	k, err := open(sid, path, syscall.KEY_SET_VALUE)
	if err != nil {
		return err
	}
	defer syscall.RegCloseKey(k)
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var first *byte
	if len(data) > 0 {
		first = &data[0]
	}
	r, _, _ := procRegSetValue.Call(uintptr(k), uintptr(unsafe.Pointer(p)), 0, uintptr(typ),
		uintptr(unsafe.Pointer(first)), uintptr(len(data)))
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

func (WindowsRegistry) SetString(sid, path, name, value string) error {
	u, err := syscall.UTF16FromString(value)
	if err != nil {
		return err
	}
	data := make([]byte, len(u)*2)
	for i, c := range u {
		data[2*i], data[2*i+1] = byte(c), byte(c>>8)
	}
	return setValue(sid, path, name, syscall.REG_SZ, data)
}

func (WindowsRegistry) SetDword(sid, path, name string, value uint32) error {
	return setValue(sid, path, name, syscall.REG_DWORD,
		[]byte{byte(value), byte(value >> 8), byte(value >> 16), byte(value >> 24)})
}

func (WindowsRegistry) Delete(sid, path string) error {
	p, err := syscall.UTF16PtrFromString(sid + `\` + path)
	if err != nil {
		return err
	}
	r, _, _ := procRegDeleteKey.Call(uintptr(syscall.HKEY_USERS), uintptr(unsafe.Pointer(p)))
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// SystemRegistry is the registry edits use on this OS.
func SystemRegistry() Registry { return WindowsRegistry{} }
