//go:build linux && (amd64 || arm64)

package filedecoy

import (
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		if os.Getenv("DF_REQUIRE_PRIVILEGED") == "1" {
			t.Fatal("DF_REQUIRE_PRIVILEGED=1, but fanotify needs root")
		}
		t.Skip("fanotify needs root")
	}
}

// decoyFiles are n files in a folder of their own, watched as decoys.
func decoyFiles(t *testing.T, w *fanWatcher, n int) (dir string, paths map[string]string) {
	t.Helper()
	dir, paths = t.TempDir(), map[string]string{}
	for i := range n {
		id := string(rune('a' + i))
		paths[id] = filepath.Join(dir, id)
		if err := os.WriteFile(paths[id], []byte("bait\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(w.Close)
	if st := w.Watch(paths); st.State != "watching" {
		t.Fatalf("%+v", st)
	}
	return dir, paths
}

func (o *opens) wait(t *testing.T, n int) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		o.mu.Lock()
		have := len(o.act)
		o.mu.Unlock()
		if have >= n {
			return
		}
	}
	t.Fatalf("want %d openings, have %d", n, len(o.act))
}

// However soon a program ends, whoever opened a bait file has a name: with
// ordinary notices alone, two of twelve had none on a real server.
func TestAProgramThatEndsAtOnceIsNamed(t *testing.T) {
	needRoot(t)
	var got opens
	w := newFanWatcher(got.opened)
	_, paths := decoyFiles(t, w, 1)
	const each, side = 60, 4
	pids := make(chan int, each*side)
	var all sync.WaitGroup
	for range side { // Side by side, so that notices queue up behind each other.
		all.Add(1)
		go func() {
			defer all.Done()
			for range each {
				cat := exec.Command("cat", paths["a"])
				if err := cat.Run(); err != nil {
					t.Error(err)
					return
				}
				pids <- cat.Process.Pid
			}
		}()
	}
	all.Wait()
	close(pids)
	ran := map[int]bool{}
	for pid := range pids {
		ran[pid] = true
	}
	time.Sleep(200 * time.Millisecond)
	got.wait(t, 1)
	got.mu.Lock()
	defer got.mu.Unlock()
	nameless, seen := 0, map[int]bool{}
	for _, a := range got.act {
		seen[a.Pid] = true
		if a.User == "" || a.Process != "cat" || !ran[a.Pid] {
			nameless++
		}
	}
	if nameless > 0 || len(seen) != len(ran) {
		t.Errorf("%d of %d openings without the name of who made them; %d of %d programs seen", nameless, len(got.act), len(seen), len(ran))
	}
}

// Only bait waits for the agent. Whatever else is in the folder belongs to the
// people who work there: an agent that hangs must not hold them up.
func TestOnlyBaitWaitsForTheAgent(t *testing.T) {
	needRoot(t)
	var got opens
	w := newFanWatcher(got.opened)
	dir, paths := decoyFiles(t, w, 2)
	theirs := filepath.Join(dir, "report.txt")
	if err := os.WriteFile(theirs, []byte("work\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	release := w.hold.pause() // As if the agent stopped in the middle of its work.
	quick := func(path string) bool {
		cat := exec.Command("cat", path)
		if err := cat.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { cat.Wait(); close(done) }()
		select {
		case <-done:
			return true
		case <-time.After(400 * time.Millisecond):
			t.Cleanup(func() { <-done })
			return false
		}
	}
	if !quick(theirs) {
		t.Error("a file that is no bait waited for the agent")
	}
	if quick(paths["a"]) {
		t.Error("the bait was opened before anybody looked at who opens it: this test proves nothing")
	}
	release()
	got.wait(t, 1)
	// Taken off the list, a file waits for nobody any more; and with the
	// watcher closed, none does.
	delete(paths, "b")
	w.Watch(paths)
	release = w.hold.pause()
	if !quick(filepath.Join(dir, "b")) {
		t.Error("a file that is bait no longer still waits")
	}
	release()
	w.Close()
	if !quick(paths["a"]) {
		t.Error("the bait waits for a watcher that is closed")
	}
}

// The agent reads its own bait to check it, on however few processors.
func TestTheAgentDoesNotWaitForItself(t *testing.T) {
	needRoot(t)
	var got opens
	w := newFanWatcher(got.opened)
	_, paths := decoyFiles(t, w, 1)
	done := make(chan struct{})
	go func() {
		for range 200 {
			if _, err := os.ReadFile(paths["a"]); err != nil {
				t.Error(err)
			}
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the agent waits for itself")
	}
	time.Sleep(50 * time.Millisecond)
	if len(got.act) != 0 {
		t.Errorf("its own reads are openings: %+v", got.act)
	}
}

// Bait that is written anew is another file: it is named again after the next
// Watch, and until then it is at least seen.
func TestBaitWrittenAnewIsHeldAgain(t *testing.T) {
	needRoot(t)
	var got opens
	w := newFanWatcher(got.opened)
	_, paths := decoyFiles(t, w, 1)
	os.Remove(paths["a"])
	if err := os.WriteFile(paths["a"], []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	w.Watch(paths)
	if err := exec.Command("cat", paths["a"]).Run(); err != nil {
		t.Fatal(err)
	}
	got.wait(t, 1)
	if a := got.act[0]; a.Process != "cat" || a.User == "" {
		t.Errorf("%+v", a)
	}
}

// A kernel or a file system that cannot hold an opening leaves the agent with
// what it had before: notices.
func TestWithoutHoldingOpeningsAreStillSeen(t *testing.T) {
	needRoot(t)
	var got opens
	w := newFanWatcher(got.opened)
	w.hold.off = true
	_, paths := decoyFiles(t, w, 1)
	sleeper := exec.Command("sh", "-c", `exec 3<"$1"; sleep 1`, "sh", paths["a"])
	if err := sleeper.Run(); err != nil {
		t.Fatal(err)
	}
	got.wait(t, 1)
	if got.act[0].Pid != sleeper.Process.Pid {
		t.Errorf("%+v", got.act)
	}
}
