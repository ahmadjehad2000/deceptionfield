package linuxsvc

import (
	"os"
	"path/filepath"
	"testing"
)

// The binary root runs is never left writable by anyone else, whatever umask
// it was installed under.
func TestNobodyElseCanReplaceTheProgram(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root owns the program")
	}
	dir := filepath.Join(t.TempDir(), "agent-x")
	exe := filepath.Join(dir, "agent-x")
	os.Mkdir(dir, 0o777) // #nosec G301
	os.Chmod(dir, 0o777) // #nosec G302
	os.WriteFile(exe, nil, 0o600)
	os.Chmod(exe, 0o777) // #nosec G302
	if err := rootOnly(exe); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, exe} {
		if st, _ := os.Stat(path); st.Mode().Perm() != 0o755 {
			t.Errorf("%s is %v", path, st.Mode().Perm())
		}
	}
	os.Chown(exe, 1234, 1234)
	if rootOnly(exe) == nil {
		t.Error("another user's program was taken")
	}
}
