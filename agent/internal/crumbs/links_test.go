package crumbs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const historyEdit = `{"unix":["ssh deploy@10.0.0.9"],"powershell":[]}`

func link(t *testing.T, target, name string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(name), 0o700)
	if err := os.Symlink(target, name); err != nil {
		t.Skipf("this user can make no links: %v", err)
	}
}

// me is a home folder of the user the test runs as.
func me(home string) Profile {
	if runtime.GOOS == "windows" {
		return Profile{Name: "alice", Home: home, UID: -1, GID: -1}
	}
	return Profile{Name: "alice", Home: home, UID: os.Getuid(), GID: os.Getgid()}
}

func managerFor(t *testing.T, p Profile) (*Manager, string) {
	state := t.TempDir()
	return New(state, func() []Profile { return []Profile{p} }, nil), state
}

// The agent is root and the home folder is not root's: a link there must not
// make it write anywhere else (S1).
func TestALinkOutOfTheHomeFolderIsRefused(t *testing.T) {
	ssh := Edit{ID: "x", Kind: "ssh-config", Content: jsonOf(t, sshContent{Block: sshBlock})}
	history := Edit{ID: "x", Kind: "history", Content: historyEdit}
	for name, c := range map[string]struct {
		edit   Edit
		make   func(home, outside string)
		reason string
	}{
		"a config that is not there yet": {ssh, func(home, outside string) {
			link(t, filepath.Join(outside, "new"), filepath.Join(home, ".ssh", "config"))
		}, "alice: .ssh/config leads out of the home folder"},
		"a config that is there": {ssh, func(home, outside string) {
			link(t, filepath.Join(outside, "file"), filepath.Join(home, ".ssh", "config"))
		}, "alice: .ssh/config leads out of the home folder"},
		"upwards": {ssh, func(home, outside string) {
			up, _ := filepath.Rel(filepath.Join(home, ".ssh"), filepath.Join(outside, "new"))
			link(t, up, filepath.Join(home, ".ssh", "config"))
		}, "alice: .ssh/config leads out of the home folder"},
		"the folder": {ssh, func(home, outside string) {
			link(t, outside, filepath.Join(home, ".ssh"))
		}, "alice: .ssh leads out of the home folder"},
		"known hosts, which could hold the name": {ssh, func(home, outside string) {
			link(t, filepath.Join(outside, "file"), filepath.Join(home, ".ssh", "known_hosts"))
		}, "alice: .ssh/known_hosts leads out of the home folder"},
		"two links": {ssh, func(home, outside string) {
			link(t, "../second", filepath.Join(home, ".ssh", "config"))
			link(t, filepath.Join(outside, "new"), filepath.Join(home, "second"))
		}, "alice: .ssh/config leads out of the home folder"},
		"links in a circle": {ssh, func(home, _ string) {
			link(t, "other", filepath.Join(home, ".ssh", "config"))
			link(t, "config", filepath.Join(home, ".ssh", "other"))
		}, "alice: .ssh/config leads out of the home folder"},
		"to nothing": {ssh, func(home, _ string) {
			link(t, "nothing", filepath.Join(home, ".ssh", "config"))
		}, "alice: .ssh/config is a link that leads nowhere"},
		"a history": {history, func(home, outside string) {
			link(t, filepath.Join(outside, "file"), filepath.Join(home, ".bash_history"))
		}, "alice: .bash_history leads out of the home folder"},
		"a folder in the place of a history": {history, func(home, _ string) {
			os.Mkdir(filepath.Join(home, ".bash_history"), 0o700)
		}, "alice: .bash_history is not a plain file"},
	} {
		t.Run(name, func(t *testing.T) {
			home, outside := t.TempDir(), t.TempDir()
			write(t, filepath.Join(outside, "file"), "theirs\n")
			c.make(home, outside)
			m, state := managerFor(t, me(home))
			st := m.Reconcile([]Edit{c.edit})["x"]
			if st.State != "failed" || st.Reason != c.reason {
				t.Errorf("%+v", st)
			}
			left, _ := os.ReadDir(outside)
			if len(left) != 1 || read(t, filepath.Join(outside, "file")) != "theirs\n" {
				t.Errorf("written outside: %v", left)
			}
			if Placed(state) {
				t.Error("an edit that was not made is on record")
			}
			m.Reconcile(nil)
			if read(t, filepath.Join(outside, "file")) != "theirs\n" {
				t.Error("the undo wrote outside")
			}
		})
	}
}

// Dotfiles kept in a folder of the same home and linked to are common: such a
// link is followed, whole path or relative, and stays a link.
func TestALinkInsideTheHomeFolderIsFollowed(t *testing.T) {
	for _, whole := range []bool{false, true} {
		home := t.TempDir()
		dots := filepath.Join(home, "dotfiles")
		write(t, filepath.Join(dots, "ssh", "config"), "Host a\n")
		write(t, filepath.Join(dots, "history"), "ls\n")
		if whole {
			link(t, filepath.Join(dots, "ssh"), filepath.Join(home, ".ssh"))
			link(t, filepath.Join(dots, "history"), filepath.Join(home, ".bash_history"))
		} else {
			link(t, filepath.Join("..", "dotfiles", "ssh", "config"), filepath.Join(home, ".ssh", "config"))
			link(t, filepath.Join("dotfiles", "history"), filepath.Join(home, ".bash_history"))
		}
		m, state := managerFor(t, me(home))
		st := m.Reconcile([]Edit{{ID: "s", Kind: "ssh-config", Content: jsonOf(t, sshContent{Block: sshBlock})},
			{ID: "h", Kind: "history", Content: historyEdit}})
		if st["s"].State != "present" || st["h"].State != "present" {
			t.Fatalf("%+v", st)
		}
		if got := read(t, filepath.Join(dots, "ssh", "config")); got != "Host a\n\n"+sshBlock {
			t.Errorf("%q", got)
		}
		m.Remove()
		if read(t, filepath.Join(dots, "ssh", "config")) != "Host a\n" || read(t, filepath.Join(dots, "history")) != "ls\n" || Placed(state) {
			t.Error("not taken back")
		}
		if st, err := os.Lstat(filepath.Join(home, ".bash_history")); err != nil || st.Mode()&os.ModeSymlink == 0 {
			t.Error("the link is gone")
		}
	}
}

// People switch their history off with a link to the null device: that is a
// profile without one, not a fault.
func TestAHistorySwitchedOffIsNoFault(t *testing.T) {
	home := t.TempDir()
	link(t, os.DevNull, filepath.Join(home, ".bash_history"))
	m, _ := managerFor(t, me(home))
	if st := m.Reconcile([]Edit{{ID: "x", Kind: "history", Content: historyEdit}})["x"]; st.State != "absent" {
		t.Errorf("%+v", st)
	}
}

// One user's trick must not keep the bait out of the others' profiles.
func TestARefusedProfileDoesNotStopTheOthers(t *testing.T) {
	alice, bob, outside := t.TempDir(), t.TempDir(), t.TempDir()
	link(t, filepath.Join(outside, "x"), filepath.Join(alice, ".ssh", "config"))
	os.MkdirAll(filepath.Join(bob, ".ssh"), 0o700)
	m := New(t.TempDir(), func() []Profile { return []Profile{me(alice), me(bob)} }, nil)
	st := m.Reconcile([]Edit{{ID: "x", Kind: "ssh-config", Content: jsonOf(t, sshContent{Block: sshBlock})}})["x"]
	if st.State != "present" || st.Reason != "" || !strings.Contains(read(t, filepath.Join(bob, ".ssh", "config")), "build-5") {
		t.Errorf("%+v", st) // A manager takes a reason only with "failed".
	}
}

// ledgerOf writes the ledger an earlier version left.
func ledgerOf(t *testing.T, state string, changes ...Change) {
	raw, err := json.Marshal(map[string]*entry{"old": {Kind: "history", Digest: "d", Changes: changes}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "crumbs.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Versions up to 0.2.5-hotfix followed any link. What they wrote is taken
// back, also outside the home folder when the file is the user's own.
func TestEditsOfEarlierVersionsAreTakenBack(t *testing.T) {
	home, other, state := t.TempDir(), t.TempDir(), t.TempDir()
	const line = "ssh deploy@10.0.0.9\n"
	plain := filepath.Join(home, ".zsh_history")
	write(t, plain, "ls\n"+line+"pwd\n")
	changes := []Change{{Kind: "append", Path: plain, Added: line}}
	if runtime.GOOS != "windows" {
		write(t, filepath.Join(other, "history"), "ls\n"+line)
		link(t, filepath.Join(other, "history"), filepath.Join(home, ".bash_history"))
		write(t, filepath.Join(other, "made"), "\n"+sshBlock)
		link(t, filepath.Join(other, "made"), filepath.Join(home, ".ssh", "config"))
		changes = append(changes, Change{Kind: "append", Path: filepath.Join(home, ".bash_history"), Added: line},
			Change{Kind: "append", Path: filepath.Join(home, ".ssh", "config"), Added: "\n" + sshBlock, Created: true})
	}
	ledgerOf(t, state, changes...)
	profiles := func() []Profile { return nil } // The account may be gone,
	if os.Getuid() == 0 {
		profiles = func() []Profile { return []Profile{me(home)} } // but is never taken for root's.
	}
	New(state, profiles, nil).Reconcile(nil)
	if read(t, plain) != "ls\npwd\n" || Placed(state) {
		t.Errorf("%q, on record: %v", read(t, plain), Placed(state))
	}
	if runtime.GOOS != "windows" {
		if read(t, filepath.Join(other, "history")) != "ls\n" {
			t.Error("left in a file outside")
		}
		if _, err := os.Stat(filepath.Join(other, "made")); !os.IsNotExist(err) {
			t.Error("the file an earlier version made is still there")
		}
	}
}
