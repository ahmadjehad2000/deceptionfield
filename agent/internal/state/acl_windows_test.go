//go:build windows

package state

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

var procSDToString = advapi32.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")

// daclOf returns path's DACL as SDDL.
func daclOf(t *testing.T, path string) string {
	t.Helper()
	p, _ := syscall.UTF16PtrFromString(path)
	var sd uintptr
	var dacl uintptr
	r, _, _ := procGetNamedSecurityInfo.Call(uintptr(unsafe.Pointer(p)), seFileObject, daclSecurityInformation,
		0, 0, uintptr(unsafe.Pointer(&dacl)), 0, uintptr(unsafe.Pointer(&sd)))
	if r != 0 {
		t.Fatalf("GetNamedSecurityInfoW %s: %v", path, syscall.Errno(r))
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	var s *uint16
	ok, _, err := procSDToString.Call(sd, sddlRevision1, daclSecurityInformation, uintptr(unsafe.Pointer(&s)), 0)
	if ok == 0 {
		t.Fatalf("ConvertSecurityDescriptorToStringSecurityDescriptorW: %v", err)
	}
	defer syscall.LocalFree(syscall.Handle(unsafe.Pointer(s)))
	return syscall.UTF16ToString(unsafe.Slice(s, 1<<16))
}

func assertRestricted(t *testing.T, path string, id identity) {
	t.Helper()
	d := daclOf(t, path)
	for _, who := range []string{";;;BU)", ";;;S-1-5-32-545)", ";;;WD)", ";;;AU)", ";;;IU)", ";;;CO)"} {
		if strings.Contains(d, who) {
			t.Errorf("%s: DACL %s grants %s", path, d, strings.Trim(who, ";)"))
		}
	}
	for _, who := range []string{";;;SY)", ";;;BA)"} {
		if !strings.Contains(d, who) {
			t.Errorf("%s: DACL %s lacks %s", path, d, strings.Trim(who, ";)"))
		}
	}
	if !id.elevated && !strings.Contains(d, ";;;"+id.user+")") {
		t.Errorf("%s: DACL %s lacks the running account %s", path, d, id.user)
	}
}

func TestStateDirectoryDACL(t *testing.T) {
	id, err := currentIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("running as %s, elevated=%v", id.user, id.elevated)
	dir := filepath.Join(t.TempDir(), "agent")
	if err := Save(Config{Manager: "https://m", Bind: "0.0.0.0", Dir: dir}); err != nil {
		t.Fatal(err)
	}
	if err := SaveCredential(dir, "secret"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "spool"), 0o700); err != nil {
		t.Fatal(err)
	}
	d := daclOf(t, dir)
	t.Logf("directory DACL %s", d)
	if !strings.HasPrefix(d, "D:P") {
		t.Errorf("directory DACL %s is not protected", d)
	}
	for _, p := range []string{dir, filepath.Join(dir, "credential"), filepath.Join(dir, "agent.json"), filepath.Join(dir, "spool")} {
		assertRestricted(t, p, id)
	}
	if _, err := Load(dir); err != nil {
		t.Fatalf("load: %v", err)
	}
}

// An existing directory, like t.TempDir or one an operator made, is
// restricted in place, and so are files already in it.
func TestExistingStateDirectoryIsRestricted(t *testing.T) {
	id, err := currentIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "agent.json"), []byte(`{"manager":"https://m","bind":"0.0.0.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(daclOf(t, dir), "D:P") {
		t.Errorf("directory DACL %s is not protected", daclOf(t, dir))
	}
	assertRestricted(t, dir, id)
	assertRestricted(t, filepath.Join(dir, "agent.json"), id)
}

func TestOwnerRule(t *testing.T) {
	id := identity{user: "S-1-5-21-1-2-3-1001"}
	for owner, want := range map[string]bool{
		"S-1-5-18":            true,  // SYSTEM
		"S-1-5-32-544":        true,  // Administrators
		"S-1-5-21-1-2-3-1001": true,  // the running account
		"S-1-5-21-1-2-3-1002": false, // another local user
		"S-1-5-32-545":        false, // Users
		"S-1-1-0":             false, // Everyone
	} {
		if got := id.trusts(owner); got != want {
			t.Errorf("trusts(%s) = %v, want %v", owner, got, want)
		}
	}
	if s := (identity{user: "S-1-5-21-9", elevated: true}).sddl(); s != "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" {
		t.Errorf("elevated sddl %s", s)
	}
	if s := (identity{user: "S-1-5-21-9"}).sddl(); s != "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-9)" {
		t.Errorf("unelevated sddl %s", s)
	}
}

func TestLoadMissingDirectoryIsNotExist(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "absent")
	if _, err := Load(dir); !os.IsNotExist(err) {
		t.Fatalf("load %s: %v", dir, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("load created the directory")
	}
}

// junction makes link a directory junction to target, skipping the test if
// mklink is unavailable.
func junction(t *testing.T, link, target string) {
	t.Helper()
	out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Skipf("mklink /J: %v: %s", err, out)
	}
}

// setTestDACL gives path the DACL in sddl, protected.
func setTestDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := securityDescriptor(sddl)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	var present, defaulted int32
	var dacl uintptr
	if r, _, err := procGetSecurityDescriptorDcl.Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted))); r == 0 {
		t.Fatal(err)
	}
	p, _ := syscall.UTF16PtrFromString(path)
	if r, _, _ := procSetNamedSecurityInfo.Call(uintptr(unsafe.Pointer(p)), seFileObject,
		daclSecurityInformation|protectedDaclSecurityInformation, 0, 0, dacl, 0); r != 0 {
		t.Fatalf("SetNamedSecurityInfoW %s: %v", path, syscall.Errno(r))
	}
}

// N1: a junction planted as the state directory is refused, and the tree it
// points at keeps its DACL.
func TestJunctionStateDirectoryIsRefused(t *testing.T) {
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "victim"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, beforeFile := daclOf(t, target), daclOf(t, filepath.Join(target, "victim"))
	link := filepath.Join(t.TempDir(), "Agent")
	junction(t, link, target)
	if err := Prepare(link); err == nil {
		t.Error("Prepare accepted a junction as the state directory")
	} else {
		t.Logf("Prepare: %v", err)
	}
	if err := SaveCredential(link, "secret"); err == nil {
		t.Error("SaveCredential accepted a junction as the state directory")
	}
	if _, err := Load(link); err == nil {
		t.Error("Load accepted a junction as the state directory")
	}
	if after := daclOf(t, target); after != before {
		t.Errorf("junction target DACL changed: %s -> %s", before, after)
	}
	if after := daclOf(t, filepath.Join(target, "victim")); after != beforeFile {
		t.Errorf("file under the junction target changed DACL: %s -> %s", beforeFile, after)
	}
	if _, err := os.Stat(filepath.Join(target, "credential")); !os.IsNotExist(err) {
		t.Error("the credential was written through the junction")
	}
}

// N1: a state directory whose parent is a junction is refused.
func TestReparsePointParentIsRefused(t *testing.T) {
	target := t.TempDir()
	parent := filepath.Join(t.TempDir(), "Deceptionfield")
	junction(t, parent, target)
	dir := filepath.Join(parent, "Agent")
	if err := Prepare(dir); err == nil {
		t.Error("Prepare accepted a state directory under a junction")
	} else {
		t.Logf("Prepare: %v", err)
	}
	if _, err := os.Stat(filepath.Join(target, "Agent")); !os.IsNotExist(err) {
		t.Error("the state directory was created through the junction")
	}
}

// A junction inside an existing state directory is refused, naming the entry,
// and the tree it points at keeps its DACL.
func TestJunctionEntryIsRefused(t *testing.T) {
	dir, target := t.TempDir(), t.TempDir()
	before := daclOf(t, target)
	junction(t, filepath.Join(dir, "spool"), target)
	err := Prepare(dir)
	if err == nil || !strings.Contains(err.Error(), "spool") {
		t.Errorf("Prepare: %v, want a refusal naming the spool entry", err)
	} else {
		t.Logf("Prepare: %v", err)
	}
	if after := daclOf(t, target); after != before {
		t.Errorf("junction target DACL changed: %s -> %s", before, after)
	}
}

// N2: a credential.tmp left in an existing directory with an extra explicit
// ACE (Everyone read) must not pass that ACE on to the credential.
func TestPlantedTmpKeepsNoACE(t *testing.T) {
	id, err := currentIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "agent")
	if err := Prepare(dir); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, "credential.tmp")
	if err := os.WriteFile(tmp, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	setTestDACL(t, tmp, "D:(A;;FR;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+id.user+")")
	if d := daclOf(t, tmp); !strings.Contains(d, ";;;WD)") {
		t.Fatalf("planted DACL not applied: %s", d)
	}
	if err := SaveCredential(dir, "secret"); err != nil {
		t.Fatal(err)
	}
	cred := filepath.Join(dir, "credential")
	t.Logf("credential DACL %s", daclOf(t, cred))
	assertRestricted(t, cred, id)
	owner, err := ownerOf(cred)
	if err != nil {
		t.Fatal(err)
	}
	if !id.trusts(owner) {
		t.Errorf("credential owned by %s", owner)
	}
}

func TestEntryRule(t *testing.T) {
	id := identity{user: "S-1-5-21-1-2-3-1001"}
	const dir, file = syscall.FILE_ATTRIBUTE_DIRECTORY, syscall.FILE_ATTRIBUTE_ARCHIVE
	for _, c := range []struct {
		owner string
		attrs uint32
		links uint32
		ok    bool
	}{
		{sidSystem, dir, 1, true},
		{sidAdministrators, file, 1, true},
		{id.user, file, 1, true},
		{"S-1-5-21-1-2-3-1002", file, 1, false}, // another local user
		{"S-1-5-32-545", dir, 1, false},         // Users
		{id.user, dir | syscall.FILE_ATTRIBUTE_REPARSE_POINT, 1, false},
		{id.user, file, 2, false}, // hard-linked from elsewhere
	} {
		err := id.check(`C:\state\x`, c.owner, c.attrs, c.links)
		if (err == nil) != c.ok {
			t.Errorf("check(%s, %#x, %d) = %v, want ok=%v", c.owner, c.attrs, c.links, err, c.ok)
		}
		if err != nil && !strings.Contains(err.Error(), `C:\state\x`) {
			t.Errorf("refusal %q does not name the entry", err)
		}
	}
}

func TestParentRule(t *testing.T) {
	id := identity{user: "S-1-5-21-1-2-3-1001"}
	const dir = syscall.FILE_ATTRIBUTE_DIRECTORY
	if err := id.checkParentRule(`C:\`, sidTrustedInstaller, dir); err != nil {
		t.Errorf("a volume root owned by TrustedInstaller was refused: %v", err)
	}
	if err := id.check(`C:\state\x`, sidTrustedInstaller, dir, 1); err == nil {
		t.Error("an entry owned by TrustedInstaller was accepted")
	}
	if err := id.checkParentRule(`C:\ProgramData\Deceptionfield`, "S-1-5-21-1-2-3-1002", dir); err == nil {
		t.Error("a parent owned by another user was accepted")
	}
	if err := id.checkParentRule(`C:\ProgramData\Deceptionfield`, sidSystem, dir|syscall.FILE_ATTRIBUTE_REPARSE_POINT); err == nil {
		t.Error("a reparse-point parent was accepted")
	}
}
