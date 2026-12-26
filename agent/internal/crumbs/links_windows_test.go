package crumbs

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A junction needs no right on Windows: any user can make one in their profile.
func TestAJunctionIsRefused(t *testing.T) {
	home, outside := t.TempDir(), t.TempDir()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(home, ".ssh"), outside).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	m, state := managerFor(t, me(home))
	st := m.Reconcile([]Edit{{ID: "x", Kind: "ssh-config", Content: jsonOf(t, sshContent{Block: sshBlock})}})["x"]
	if st.State != "failed" {
		t.Errorf("%+v", st)
	}
	if left, _ := os.ReadDir(outside); len(left) != 0 || Placed(state) {
		t.Errorf("written through the junction: %v", left)
	}
	// Nor is an edit taken back through one that came later.
	const line = "ssh deploy@10.0.0.9\n"
	write(t, filepath.Join(outside, "config"), "keep\n"+line)
	ledgerOf(t, state, Change{Kind: "append", Path: filepath.Join(home, ".ssh", "config"), Added: line})
	New(state, m.profiles, nil).Reconcile(nil)
	if got := read(t, filepath.Join(outside, "config")); got != "keep\n"+line {
		t.Errorf("%q", got)
	}
}

// A hard link gives a system file a name in the profile.
func TestAFileWithASecondNameIsRefused(t *testing.T) {
	home, outside := t.TempDir(), t.TempDir()
	write(t, filepath.Join(outside, "file"), "theirs\r\n")
	if err := os.Link(filepath.Join(outside, "file"), filepath.Join(home, ".bash_history")); err != nil {
		t.Skip(err)
	}
	m, _ := managerFor(t, me(home))
	st := m.Reconcile([]Edit{{ID: "x", Kind: "history", Content: historyEdit}})["x"]
	if st.State != "failed" || read(t, filepath.Join(outside, "file")) != "theirs\r\n" {
		t.Errorf("%+v", st)
	}
}
