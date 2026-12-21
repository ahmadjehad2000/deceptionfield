//go:build windows

package crumbs

import (
	"fmt"
	"os"
	"os/user"
	"sort"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// The real registry (VER-007): a PuTTY and a WinSCP saved session placed in
// the current user's own hive (HKEY_USERS\<sid>, writable without
// elevation), read back, then withdrawn, leaving every key on their paths as
// it was. The other tests use a fake registry.
func TestRealRegistrySessionsArePlacedAndWithdrawnWithoutATrace(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	sid, reg := u.Uid, WindowsRegistry{}
	if !strings.HasPrefix(sid, "S-1-5-") || !reg.Loaded(sid) {
		if os.Getenv("DF_REQUIRE_PRIVILEGED") == "1" {
			t.Fatalf("the hive of %s is not loaded", sid)
		}
		t.Skipf("the hive of %s is not loaded", sid)
	}
	roots := map[string]string{"putty": `Software\SimonTatham\PuTTY\Sessions`, "winscp": `Software\Martin Prikryl\WinSCP 2\Sessions`}
	name := fmt.Sprintf("df-verify-%d", os.Getpid())
	snapshot := func() map[string]string {
		out := map[string]string{}
		for _, root := range roots {
			parts := strings.Split(root, `\`)
			for i := 1; i <= len(parts); i++ {
				path := strings.Join(parts[:i], `\`)
				keys, found := subkeys(sid, path)
				out[path] = fmt.Sprint(found, keys)
			}
		}
		return out
	}
	before := snapshot()
	m := New(t.TempDir(), func() []Profile { return []Profile{{Home: t.TempDir(), UID: -1, GID: -1, SID: sid}} }, reg)
	t.Cleanup(func() { m.Reconcile(nil) })
	st := m.Reconcile([]Edit{{ID: "bc-putty", Kind: "putty", Content: session(t, roots["putty"], name)},
		{ID: "bc-winscp", Kind: "winscp", Content: session(t, roots["winscp"], name)}})
	for id, root := range map[string]string{"bc-putty": roots["putty"], "bc-winscp": roots["winscp"]} {
		if st[id].State != "present" {
			t.Fatalf("%s: %+v", id, st[id])
		}
		if got := readString(sid, root+`\`+name, "HostName"); got != "10.20.0.5" {
			t.Fatalf("%s HostName %q", id, got)
		}
		if got := readDword(sid, root+`\`+name, "PortNumber"); got != 22 {
			t.Fatalf("%s PortNumber %d", id, got)
		}
	}
	m.Reconcile(nil)
	after := snapshot()
	for path, was := range before {
		if after[path] != was {
			t.Errorf("%s: before %s, after %s", path, was, after[path])
		}
	}
}

func subkeys(sid, path string) ([]string, bool) {
	k, err := open(sid, path, syscall.KEY_READ)
	if err != nil {
		return nil, false
	}
	defer syscall.RegCloseKey(k)
	var out []string
	for i := uint32(0); ; i++ {
		buf := make([]uint16, 256)
		n := uint32(len(buf))
		if syscall.RegEnumKeyEx(k, i, &buf[0], &n, nil, nil, nil, nil) != nil {
			break
		}
		out = append(out, syscall.UTF16ToString(buf[:n]))
	}
	sort.Strings(out)
	return out, true
}

func query(sid, path, name string) ([]byte, uint32) {
	k, err := open(sid, path, syscall.KEY_READ)
	if err != nil {
		return nil, 0
	}
	defer syscall.RegCloseKey(k)
	p, _ := syscall.UTF16PtrFromString(name)
	buf := make([]byte, 1024)
	n, typ := uint32(len(buf)), uint32(0)
	if syscall.RegQueryValueEx(k, p, nil, &typ, &buf[0], &n) != nil {
		return nil, 0
	}
	return buf[:n], typ
}

func readString(sid, path, name string) string {
	data, typ := query(sid, path, name)
	if typ != syscall.REG_SZ || len(data) < 2 {
		return ""
	}
	return syscall.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&data[0])), len(data)/2))
}

func readDword(sid, path, name string) uint32 {
	data, typ := query(sid, path, name)
	if typ != syscall.REG_DWORD || len(data) != 4 {
		return 0
	}
	return uint32(data[0]) | uint32(data[1])<<8 | uint32(data[2])<<16 | uint32(data[3])<<24
}
