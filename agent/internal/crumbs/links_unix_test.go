//go:build !windows

package crumbs

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// A pipe in a file's place must not hold the agent up for ever.
func TestAPipeIsNotOpened(t *testing.T) {
	home := t.TempDir()
	os.Mkdir(filepath.Join(home, ".ssh"), 0o700)
	for _, name := range []string{".bash_history", ".ssh/known_hosts"} {
		if err := syscall.Mkfifo(filepath.Join(home, name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, _ := managerFor(t, me(home))
	done := make(chan struct{})
	go func() {
		defer close(done)
		st := m.Reconcile([]Edit{{ID: "h", Kind: "history", Content: historyEdit},
			{ID: "s", Kind: "ssh-config", Content: jsonOf(t, sshContent{Block: sshBlock})}})
		if st["h"].Reason != "alice: .bash_history is not a plain file" || st["s"].Reason != "alice: .ssh/known_hosts is not a plain file" {
			t.Errorf("%+v", st)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the agent waits for a pipe")
	}
}

// While the agent takes an edit back, the user swaps their file for a link to
// somebody else's that holds the same lines. That one must stay as it is.
func TestAFileSwappedDuringTheUndoIsNotWrittenThrough(t *testing.T) {
	const line = "ssh deploy@10.0.0.9\n"
	home, outside := t.TempDir(), t.TempDir()
	victim := filepath.Join(outside, "victim")
	history := filepath.Join(home, ".bash_history")
	write(t, victim, "keep\n"+line)
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; !stop.Load(); i++ {
			next := filepath.Join(home, "next")
			if i%2 == 0 {
				os.WriteFile(next, []byte("ls\n"+line), 0o600)
			} else {
				os.Symlink(victim, next)
			}
			os.Rename(next, history)
		}
	}()
	// Somebody else's file: no user here has this number, so nothing outside
	// the home folder counts as theirs.
	for i := 0; i < 3000; i++ {
		cut(Change{Kind: "append", Path: history, Added: line, Created: i%2 == 0}, 1<<30)
	}
	stop.Store(true)
	<-done
	if got := read(t, victim); got != "keep\n"+line {
		t.Fatalf("written through the link: %q", got)
	}
}

// With root's rights: the user's file is given to them, and what is somebody
// else's inside their home folder is left alone.
func TestOnlyTheUsersOwnFilesAreTouched(t *testing.T) {
	if os.Getuid() != 0 {
		if os.Getenv("DF_REQUIRE_PRIVILEGED") == "1" {
			t.Fatal("needs root")
		}
		t.Skip("needs root")
	}
	const alice, bob = 54321, 54322
	ssh := Edit{ID: "s", Kind: "ssh-config", Content: jsonOf(t, sshContent{Block: sshBlock})}
	history := Edit{ID: "h", Kind: "history", Content: historyEdit}
	home := t.TempDir()
	os.Mkdir(filepath.Join(home, ".ssh"), 0o700)
	os.Chown(home, alice, alice)
	os.Chown(filepath.Join(home, ".ssh"), alice, alice)
	write(t, filepath.Join(home, ".bash_history"), "ls\n") // root's, as sudo leaves it
	m, _ := managerFor(t, Profile{Name: "alice", Home: home, UID: alice, GID: alice})
	st := m.Reconcile([]Edit{ssh, history})
	if st["s"].State != "present" || st["h"].Reason != "alice: .bash_history does not belong to this user" {
		t.Fatalf("%+v", st)
	}
	info, _ := os.Stat(filepath.Join(home, ".ssh", "config"))
	if sys := info.Sys().(*syscall.Stat_t); sys.Uid != alice || sys.Gid != alice || info.Mode().Perm() != 0o600 {
		t.Errorf("made for %d:%d %v", sys.Uid, sys.Gid, info.Mode())
	}
	m.Remove()
	if _, err := os.Stat(filepath.Join(home, ".ssh", "config")); !os.IsNotExist(err) || read(t, filepath.Join(home, ".bash_history")) != "ls\n" {
		t.Error("not as before")
	}

	// A folder of somebody else inside the home folder, and .ssh a link to it.
	os.Remove(filepath.Join(home, ".ssh"))
	os.Mkdir(filepath.Join(home, "jobs"), 0o755)
	link(t, "jobs", filepath.Join(home, ".ssh"))
	if st := m.Reconcile([]Edit{ssh})["s"]; st.Reason != "alice: .ssh does not belong to this user" {
		t.Errorf("%+v", st)
	}
	if left, _ := os.ReadDir(filepath.Join(home, "jobs")); len(left) != 0 {
		t.Errorf("made in somebody else's folder: %v", left)
	}

	// An edit an earlier version made through a link: taken back in the
	// user's own file, not in another's.
	outside, line := t.TempDir(), "ssh deploy@10.0.0.9\n"
	for name, uid := range map[string]int{"alices": alice, "bobs": bob} {
		write(t, filepath.Join(outside, name), "ls\n"+line)
		os.Chown(filepath.Join(outside, name), uid, uid)
	}
	for name, want := range map[string]string{"alices": "ls\n", "bobs": "ls\n" + line} {
		os.Remove(filepath.Join(home, ".bash_history"))
		link(t, filepath.Join(outside, name), filepath.Join(home, ".bash_history"))
		state := t.TempDir()
		ledgerOf(t, state, Change{Kind: "append", Path: filepath.Join(home, ".bash_history"), Added: line})
		New(state, m.profiles, nil).Reconcile(nil)
		if got := read(t, filepath.Join(outside, name)); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
}
