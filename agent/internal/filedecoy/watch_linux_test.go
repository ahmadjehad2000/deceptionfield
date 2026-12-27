//go:build linux && (amd64 || arm64)

package filedecoy

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// meta is one fanotify_event_metadata record as the kernel lays it out on
// amd64 and arm64 (little-endian).
func meta(size uint32, vers byte, mask uint64, fd, pid int32) []byte {
	le32 := func(v uint32) []byte { return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }
	b := le32(size)
	b = append(b, vers, 0, 24, 0)
	b = append(b, le32(uint32(mask))...)
	b = append(b, le32(uint32(mask>>32))...)
	b = append(b, le32(uint32(fd))...)
	return append(b, le32(uint32(pid))...)
}

func TestParseFanotifyEvents(t *testing.T) {
	fixture := []byte{
		// event_len 24, vers 3, reserved, metadata_len 24, mask FAN_OPEN, fd 7, pid 1234
		24, 0, 0, 0, 3, 0, 24, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0xd2, 0x04, 0, 0,
		// FAN_Q_OVERFLOW with FAN_NOFD (-1), pid 0
		24, 0, 0, 0, 3, 0, 24, 0, 0, 0x40, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0,
	}
	evs, err := parseEvents(fixture)
	if err != nil || len(evs) != 2 {
		t.Fatalf("%v %+v", err, evs)
	}
	if evs[0] != (fanEvent{mask: fanOpen, fd: 7, pid: 1234}) || evs[1] != (fanEvent{mask: fanQOverflow, fd: -1}) {
		t.Fatalf("%+v", evs)
	}
	// A longer record (info records follow the metadata) is skipped whole.
	long := append(meta(32, 3, fanOpen, 5, 9), make([]byte, 8)...)
	if evs, err := parseEvents(append(long, meta(24, 3, fanOpen, 6, 10)...)); err != nil || len(evs) != 2 || evs[1].fd != 6 {
		t.Fatalf("%v %+v", err, evs)
	}
	// A malformed record ends the parse; one long enough to hold an fd is
	// returned with no mask, so its fd is closed and nothing is reported;
	// one of an unknown version yields nothing of it.
	for name, buf := range map[string][]byte{
		"short len":   append(meta(24, 3, fanOpen, 7, 1), meta(8, 3, fanOpen, 8, 1)...),
		"past buffer": append(meta(24, 3, fanOpen, 7, 1), meta(48, 3, fanOpen, 8, 1)...),
	} {
		evs, err := parseEvents(buf)
		if err == nil || len(evs) != 2 || evs[0].fd != 7 || evs[1] != (fanEvent{fd: 8}) {
			t.Errorf("%s: %v %+v", name, err, evs)
		}
	}
	if evs, err := parseEvents(append(meta(24, 3, fanOpen, 7, 1), 24, 0, 0)); err == nil || len(evs) != 1 {
		t.Errorf("truncated: %v %+v", err, evs)
	}
	evs, err = parseEvents(append(meta(24, 3, fanOpen, 7, 1), meta(24, 2, fanOpen, 8, 1)...))
	if !errors.Is(err, errFanVersion) || len(evs) != 1 || evs[0].fd != 7 {
		t.Errorf("version: %v %+v", err, evs)
	}
}

type opens struct {
	mu  sync.Mutex
	ids []string
	act []wire.Actor
}

func (o *opens) opened(id string, actor func() wire.Actor) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.ids = append(o.ids, id)
	o.act = append(o.act, actor())
}

func openFD(t *testing.T, path string) int32 {
	t.Helper()
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	return int32(fd)
}

func closed(fd int32) bool {
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	return errno == syscall.EBADF
}

func idOf(t *testing.T, path string) string {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	return statID(&st)
}

func TestOwnPidOpensAreDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.txt")
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	o := &opens{}
	w := newFanWatcher(o.opened)
	own, other, dir := openFD(t, path), openFD(t, path), openFD(t, filepath.Dir(path))
	w.dispatch([]fanEvent{
		{mask: fanOpen, fd: own, pid: int32(os.Getpid())},
		{mask: fanOpen, fd: other, pid: 1},
		{mask: fanOpen, fd: dir, pid: 1}, // the folder itself is no file
		{mask: fanQOverflow, fd: -1},
	})
	if len(o.ids) != 1 || o.ids[0] != idOf(t, path) || o.act[0].Pid != 1 {
		t.Fatalf("want only the other process's open: %v %+v", o.ids, o.act)
	}
	if !closed(own) || !closed(other) || !closed(dir) {
		t.Fatal("an event's fd was left open")
	}
}

// streamRig is a watcher in watching whose group is a pipe the test writes
// records into, watching the folder of a real file.
func streamRig(t *testing.T) (w *fanWatcher, o *opens, pw *os.File, path string, paths map[string]string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "a.txt")
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	o = &opens{}
	w = newFanWatcher(o.opened)
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pw.Close() })
	w.st.step(watchStart, "")
	w.st.step(watchArmed, "")
	paths = map[string]string{"p1": path}
	w.fan, w.tried = pr, folders(paths)
	return w, o, pw, path, paths
}

func TestMalformedEventLosesTheStream(t *testing.T) {
	w, o, pw, path, paths := streamRig(t)
	good, bad := openFD(t, path), openFD(t, path)
	pw.Write(append(meta(24, 3, fanOpen, good, 1), meta(8, 3, fanOpen, bad, 1)...))
	w.readers.Add(1)
	w.read(w.fan) // returns once the stream is lost
	if !closed(good) || !closed(bad) {
		t.Fatal("a record's fd was left open")
	}
	if len(o.ids) != 1 {
		t.Fatalf("the good record before the bad one is still reported: %v", o.ids)
	}
	if st := w.st.report(); st.State != "unavailable" || st.Reason != reasonReadFailed || w.fan != nil {
		t.Fatalf("%+v", st)
	}
	// The same folders are not retried every sync.
	if st := w.Watch(paths); st.State != "unavailable" {
		t.Fatalf("%+v", st)
	}
}

func TestUnknownEventVersionStopsForGood(t *testing.T) {
	w, o, pw, path, _ := streamRig(t)
	good, guessed := openFD(t, path), openFD(t, path)
	t.Cleanup(func() { syscall.Close(int(guessed)) })
	pw.Write(append(meta(24, 3, fanOpen, good, 1), meta(24, 2, fanOpen, guessed, 1)...))
	w.readers.Add(1)
	w.read(w.fan)
	if !closed(good) || closed(guessed) {
		t.Fatal("want the good record's fd closed and the unknown record's left alone")
	}
	if len(o.ids) != 1 {
		t.Fatalf("%v", o.ids)
	}
	if st := w.st.report(); st.State != "unavailable" || st.Reason != reasonFanVersion || w.fan != nil {
		t.Fatalf("%+v", st)
	}
	// Not restarted for the life of the process, even for new folders.
	if st := w.Watch(map[string]string{"p2": filepath.Join(t.TempDir(), "b.txt")}); st.State != "unavailable" ||
		st.Reason != reasonFanVersion || w.fan != nil {
		t.Fatalf("%+v", st)
	}
	// Nor after Close, when the watcher is used again.
	w.Close()
	if st := w.Watch(map[string]string{"p3": filepath.Join(t.TempDir(), "c.txt")}); st.State != "unavailable" ||
		st.Reason != reasonFanVersion || w.fan != nil {
		t.Fatalf("after Close: %+v", st)
	}
}

// symlinkedRig is a rig whose documents folder is reached through a
// symlinked path component.
func symlinkedRig(t *testing.T) (*rig, string) {
	r := newRig(t)
	link := filepath.Join(t.TempDir(), "docs")
	if err := os.Symlink(r.docs, link); err != nil {
		t.Fatal(err)
	}
	real := r.docs
	r.m.dirs[locationDocuments] = link
	r.place(t, placement("p1", "a.txt", "documents"))
	return r, filepath.Join(real, "a.txt")
}

func TestOpenMatchesByIdentityThroughASymlinkedFolder(t *testing.T) {
	r, real := symlinkedRig(t)
	w := newFanWatcher(r.m.OpenedFile)
	w.dispatch([]fanEvent{{mask: fanOpen, fd: openFD(t, real), pid: 1}})
	if evs := r.events(); len(evs) != 1 || evs[0].Action != "read" || *evs[0].Placement != "p1" {
		t.Fatalf("%+v", evs)
	}
	// Another file in the same folder is no decoy.
	other := filepath.Join(filepath.Dir(real), "other.txt")
	os.WriteFile(other, []byte("x"), 0o644)
	r.advance(61 * time.Second)
	r.m.Check()
	w.dispatch([]fanEvent{{mask: fanOpen, fd: openFD(t, other), pid: 1}})
	if evs := r.events(); len(evs) != 1 {
		t.Fatalf("%+v", evs)
	}
}

func TestDispatchedOpensAreRateCapped(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	w := newFanWatcher(r.m.OpenedFile)
	for range 100 {
		w.dispatch([]fanEvent{{mask: fanOpen, fd: openFD(t, path), pid: 1}})
	}
	if evs := r.events(); len(evs) != 1 || evs[0].Action != "read" || evs[0].Actor.Pid != 1 {
		t.Fatalf("want the first open only: %+v", evs)
	}
	r.advance(61 * time.Second)
	r.m.Check()
	if evs := r.events(); len(evs) != 2 || *evs[1].Actor != (wire.Actor{User: evs[0].Actor.User, Process: "+99 more"}) {
		t.Fatalf("want one summary of 99: %+v", evs)
	}
}

func TestUnprivilegedWatcherIsUnavailable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("runs as root")
	}
	r := newRig(t)
	w := NewWatcher(r.m)
	t.Cleanup(w.Close)
	if st := w.Watch(map[string]string{}); st.State != "off" {
		t.Fatalf("no decoys, still started: %+v", st)
	}
	r.place(t, placement("p1", "a.txt", "documents"))
	if st := w.Watch(r.m.Paths()); st.State != "unavailable" || st.Reason != reasonFanPerm {
		t.Fatalf("%+v", st)
	}
}

// waitEvents waits until n events have been emitted.
func (r *rig) waitEvents(t *testing.T, n int) []wire.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if evs := r.events(); len(evs) >= n {
			return evs
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("want %d events, got %+v", n, r.events())
	return nil
}

func TestFanotifyReportsOpen(t *testing.T) {
	if os.Geteuid() != 0 {
		if os.Getenv("DF_REQUIRE_PRIVILEGED") == "1" {
			t.Fatal("DF_REQUIRE_PRIVILEGED=1, but fanotify needs root")
		}
		t.Skip("fanotify needs root")
	}
	r, real := symlinkedRig(t)
	path := r.m.Paths()["p1"]
	w := NewWatcher(r.m)
	t.Cleanup(w.Close)
	if st := w.Watch(r.m.Paths()); st.State != "watching" {
		t.Fatalf("%+v", st)
	}
	// The agent's own reads, as the drift check makes them, are not opens;
	// nor is another file in the folder.
	r.m.Check()
	if _, err := os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(filepath.Dir(real), "other.txt")
	os.WriteFile(other, []byte("x"), 0o644)
	if err := exec.Command("cat", other).Run(); err != nil {
		t.Fatal(err)
	}
	// Opened through the real folder, not the symlinked one in the plan.
	cat := exec.Command("cat", real)
	if err := cat.Run(); err != nil {
		t.Fatal(err)
	}
	evs := r.waitEvents(t, 1)
	time.Sleep(100 * time.Millisecond)
	if evs = r.events(); len(evs) != 1 {
		t.Fatalf("want one open: %+v", evs)
	}
	// It waited until it was named, however soon it was gone.
	if a := evs[0].Actor; evs[0].Action != "read" || a == nil || a.Pid != cat.Process.Pid || a.Process != "cat" || a.User == "" {
		t.Fatalf("%+v %+v", evs[0], evs[0].Actor)
	}

	// A restored decoy is a new inode in the same folder: it is watched, and
	// held, at once, with no new Watch.
	os.Remove(path)
	r.advance(61 * time.Second)
	r.m.Check() // delete event, restore, open window closed
	fresh := make(chan struct{})
	release := w.(*fanWatcher).hold.pause()
	go func() { exec.Command("head", "-c1", path).Run(); close(fresh) }()
	select {
	case <-fresh:
		t.Error("the restored decoy was opened before anybody looked at who opens it")
	case <-time.After(200 * time.Millisecond):
	}
	release()
	<-fresh
	r.waitEvents(t, 3)
	r.advance(61 * time.Second)
	r.m.Check()
	// A process still running when the event is read is named, with its uid.
	sh := exec.Command("sh", "-c", `exec 3<"$1"; sleep 2`, "sh", path)
	if err := sh.Start(); err != nil {
		t.Fatal(err)
	}
	defer sh.Wait()
	defer sh.Process.Kill()
	evs = r.waitEvents(t, 4)
	me := actorOf(os.Getpid()).User // the same session, so the same sign-in
	if a := evs[3].Actor; evs[1].Action != "delete" || evs[3].Action != "read" || a.Pid != sh.Process.Pid ||
		a.Process != "sh" || a.User != me {
		t.Fatalf("%+v %+v", evs, evs[3].Actor)
	}
	if st := w.Watch(r.m.Paths()); st.State != "watching" {
		t.Fatalf("%+v", st)
	}

	// With no decoys left the group stays up but marks nothing: starting.
	if st := w.Watch(map[string]string{}); st.State != "starting" || st.Reason != reasonNoFolder {
		t.Fatalf("%+v", st)
	}
	done := make(chan struct{})
	go func() { w.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not stop the reader")
	}
	if st := w.Watch(map[string]string{}); st.State != "off" {
		t.Fatalf("after Close: %+v", st)
	}
}
