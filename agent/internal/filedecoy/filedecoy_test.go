package filedecoy

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// --- state tables ---------------------------------------------------------

func TestFileTransitionTable(t *testing.T) {
	legal := map[[2]string]status{
		{"absent", "placed"}:                  present,
		{"failed-to-place", "placed"}:         present,
		{"failed-to-restore", "restored"}:     present,
		{"present", "rewritten"}:              present,
		{"present", "drift-seen"}:             drifted,
		{"absent", "drift-seen"}:              drifted,
		{"drifted", "restore-begun"}:          restoring,
		{"restoring", "restored"}:             present,
		{"absent", "write-failed"}:            failedToPlace,
		{"failed-to-place", "write-failed"}:   failedToPlace,
		{"present", "write-failed"}:           failedToRestore,
		{"drifted", "write-failed"}:           failedToRestore,
		{"restoring", "write-failed"}:         failedToRestore,
		{"failed-to-restore", "write-failed"}: failedToRestore,
	}
	for _, from := range allStatuses {
		for _, tr := range allTriggers {
			to, err := transition(from, tr)
			want, ok := legal[[2]string{string(from), string(tr)}]
			switch {
			case ok && (err != nil || to != want):
				t.Errorf("%s --%s--> got (%s, %v), want %s", from, tr, to, err, want)
			case !ok && err == nil:
				t.Errorf("%s --%s--> %s should be illegal", from, tr, to)
			case !ok && to != from:
				t.Errorf("%s --%s--> illegal move must keep the state, got %s", from, tr, to)
			}
		}
	}
}

func TestWatchTransitionTable(t *testing.T) {
	legal := map[[2]string]watchStatus{
		{"off", "start"}:         watchStarting,
		{"unavailable", "start"}: watchStarting,
		{"starting", "armed"}:    watchWatching,
		{"watching", "armed"}:    watchWatching,
		{"starting", "disarmed"}: watchStarting,
		{"watching", "disarmed"}: watchStarting,
		{"starting", "refused"}:  watchUnavailable,
		{"watching", "refused"}:  watchUnavailable,
		{"off", "stop"}:          watchOff,
		{"starting", "stop"}:     watchOff,
		{"watching", "stop"}:     watchOff,
		{"unavailable", "stop"}:  watchOff,
	}
	for _, from := range allWatchStatuses {
		for _, tr := range allWatchTriggers {
			to, err := transitionWatch(from, tr)
			want := legal[[2]string{string(from), string(tr)}]
			switch {
			case want != "" && (err != nil || to != want):
				t.Errorf("%s --%s--> got (%s, %v), want %s", from, tr, to, err, want)
			case want == "" && err == nil:
				t.Errorf("%s --%s--> %s should be illegal", from, tr, to)
			case want == "" && to != from:
				t.Errorf("%s --%s--> illegal move must keep the state, got %s", from, tr, to)
			}
		}
	}
	if _, err := transitionWatch(watchOff, "nonsense"); err == nil {
		t.Error("an unknown trigger must be illegal")
	}
}

// --- rig ------------------------------------------------------------------

type rig struct {
	m      *Manager
	docs   string
	shared string
	ledger string

	mu  sync.Mutex
	evs []wire.Event
	now time.Time
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{
		docs:   t.TempDir(),
		shared: filepath.Join(t.TempDir(), "decoys"), // created on first placement
		ledger: filepath.Join(t.TempDir(), "decoys.json"),
		now:    time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC),
	}
	r.m = New(r.shared, r.ledger, r.sink, r.clock)
	r.m.dirs[locationDocuments] = r.docs // the test hook for the OS folder
	return r
}

func (r *rig) sink(ev wire.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs = append(r.evs, ev)
}

func (r *rig) clock() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.now
}

func (r *rig) advance(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.now = r.now.Add(d)
}

func (r *rig) events() []wire.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.evs)
}

const body = "Payroll export Q3\nAccount: 0042\n"

func placement(id, name, location string) wire.Placement {
	return wire.Placement{ID: id, Listener: "endpoint", Asset: "a1", Title: "Payroll", Audience: "restricted",
		Owner: "finance", FileName: name, FileLocation: location}
}

func assets() map[string]string { return map[string]string{"a1": body} }

func (r *rig) place(t *testing.T, ps ...wire.Placement) {
	t.Helper()
	r.m.Reconcile(ps, assets(), 7)
}

func (r *rig) state(t *testing.T, id string) wire.FileState {
	t.Helper()
	st, ok := r.m.States()[id]
	if !ok {
		t.Fatalf("no state for %s in %v", id, r.m.States())
	}
	return st
}

func (r *rig) wantPresent(t *testing.T, path string) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("decoy missing: %v", err)
	}
	if !fi.Mode().IsRegular() {
		t.Fatalf("decoy is not a regular file: %v", fi.Mode())
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o644 {
		t.Fatalf("decoy mode %v, want 0644", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != body {
		t.Fatalf("decoy content %q, %v", raw, err)
	}
}

func (r *rig) wantOneDrift(t *testing.T, action string) {
	t.Helper()
	evs := r.events()
	if len(evs) != 1 {
		t.Fatalf("want one %s event, got %+v", action, evs)
	}
	ev := evs[0]
	if ev.Action != action || ev.Outcome != "drifted" || ev.Peer != "127.0.0.1" || ev.Listener != "endpoint" ||
		ev.Placement == nil || *ev.Placement != "p1" || ev.Revision != 7 || ev.Version != 1 || ev.ID == "" ||
		ev.Actor != nil || !ev.Observed.Equal(r.clock()) {
		t.Fatalf("bad drift event %+v", ev)
	}
}

// --- placement ------------------------------------------------------------

func TestPlaceMakesPresent(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "Payroll Q3.txt", "documents"), placement("p2", "keys.txt", "shared"))
	for id, path := range map[string]string{
		"p1": filepath.Join(r.docs, "Payroll Q3.txt"),
		"p2": filepath.Join(r.shared, "keys.txt"),
	} {
		if st := r.state(t, id); st != (wire.FileState{State: "present"}) {
			t.Fatalf("%s: %+v", id, st)
		}
		if got := r.m.Paths()[id]; got != path {
			t.Fatalf("%s path %q, want %q", id, got, path)
		}
		r.wantPresent(t, path)
	}
	// No temp file is left behind next to the decoy.
	entries, _ := os.ReadDir(r.docs)
	if len(entries) != 1 {
		t.Fatalf("documents holds %v", entries)
	}
	r.m.Check()
	if evs := r.events(); len(evs) != 0 {
		t.Fatalf("an untouched decoy emitted %+v", evs)
	}
}

func TestReconcileIsIdempotentAndRewritesChangedContent(t *testing.T) {
	r := newRig(t)
	p := placement("p1", "a.txt", "documents")
	r.place(t, p)
	path := r.m.Paths()["p1"]
	before, _ := os.Lstat(path)
	r.place(t, p)
	after, _ := os.Lstat(path)
	if !os.SameFile(before, after) {
		t.Fatal("an unchanged plan rewrote the decoy")
	}
	r.m.Reconcile([]wire.Placement{p}, map[string]string{"a1": "new text"}, 8)
	if raw, _ := os.ReadFile(path); string(raw) != "new text" {
		t.Fatalf("content not updated: %q", raw)
	}
	r.m.Check()
	if evs := r.events(); len(evs) != 0 || r.state(t, "p1").State != "present" {
		t.Fatalf("a plan change is not drift: %+v %+v", evs, r.m.States())
	}
}

// --- drift ----------------------------------------------------------------

func TestDeleteEmitsOneEventAndRestores(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	r.m.Check()
	r.wantOneDrift(t, "delete")
	r.wantPresent(t, path)
	if st := r.state(t, "p1"); st.State != "present" {
		t.Fatalf("after restore: %+v", st)
	}
	r.m.Check()
	if len(r.events()) != 1 {
		t.Fatalf("a restored decoy drifted again: %+v", r.events())
	}
}

func TestEditIsModify(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	// Same size, different bytes: only the hash can tell.
	if err := os.WriteFile(path, bytes.ToUpper([]byte(body)), 0o644); err != nil {
		t.Fatal(err)
	}
	r.m.Check()
	r.wantOneDrift(t, "modify")
	r.wantPresent(t, path)
}

func TestModeChangeIsModify(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	r.m.Check()
	r.wantOneDrift(t, "modify")
	r.wantPresent(t, path)
}

func TestReplacedWithSameContentIsRename(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	if err := os.Rename(path, path+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chmod(path, 0o644) // undo the umask so only the identity differs
	r.m.Check()
	r.wantOneDrift(t, "rename")
	r.wantPresent(t, path)
}

func TestSymlinkIsModifyAndTargetUntouched(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	target := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(target, []byte("not the agent's"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Remove(path)
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	r.m.Check()
	r.wantOneDrift(t, "modify")
	r.wantPresent(t, path)
	if raw, err := os.ReadFile(target); err != nil || string(raw) != "not the agent's" {
		t.Fatalf("the symlink target was touched: %q %v", raw, err)
	}
}

func TestJunctionIsModifyAndTargetUntouched(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("junctions are a Windows reparse point")
	}
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	target := t.TempDir()
	keep := filepath.Join(target, "keep.txt")
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Remove(path)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", path, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	r.m.Check()
	r.wantOneDrift(t, "modify")
	r.wantPresent(t, path)
	if raw, err := os.ReadFile(keep); err != nil || string(raw) != "keep" {
		t.Fatalf("the junction target was touched: %q %v", raw, err)
	}
}

// --- failure and removal --------------------------------------------------

func TestMissingFolderFailsThenRetries(t *testing.T) {
	r := newRig(t)
	r.m.dirs[locationDocuments] = filepath.Join(r.docs, "gone", "missing") // its parent is missing too
	r.place(t, placement("p1", "a.txt", "documents"))
	st := r.state(t, "p1")
	if st.State != "failed" || st.Reason == "" || len(st.Reason) > 80 || strings.ContainsAny(st.Reason, `/\`) {
		t.Fatalf("want failed with a short reason and no path, got %+v", st)
	}
	r.m.Check() // still missing: stays failed, no event, no panic
	if st := r.state(t, "p1"); st.State != "failed" || len(r.events()) != 0 {
		t.Fatalf("%+v %+v", st, r.events())
	}
	if err := os.MkdirAll(filepath.Join(r.docs, "gone", "missing"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.m.Check()
	if st := r.state(t, "p1"); st != (wire.FileState{State: "present"}) {
		t.Fatalf("retry did not place: %+v", st)
	}
	r.wantPresent(t, filepath.Join(r.docs, "gone", "missing", "a.txt"))
	if len(r.events()) != 0 {
		t.Fatalf("a retry is not drift: %+v", r.events())
	}
}

func TestUnwritableFolderFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits do not restrict writes on Windows; the missing-folder test covers failure")
	}
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	r := newRig(t)
	if err := os.Chmod(r.docs, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(r.docs, 0o755) })
	r.place(t, placement("p1", "a.txt", "documents"))
	if st := r.state(t, "p1"); st.State != "failed" || st.Reason != reasonNotWritable {
		t.Fatalf("%+v", st)
	}
	os.Chmod(r.docs, 0o755)
	r.m.Check()
	if st := r.state(t, "p1"); st.State != "present" {
		t.Fatalf("retry: %+v", st)
	}
}

func TestRemovedPlacementDeletesWithoutEvent(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"), placement("p2", "b.txt", "documents"))
	gone := r.m.Paths()["p1"]
	r.place(t, placement("p2", "b.txt", "documents"))
	if _, err := os.Lstat(gone); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("removed decoy still there: %v", err)
	}
	if _, ok := r.m.States()["p1"]; ok {
		t.Fatal("removed placement kept its state entry")
	}
	r.m.Reconcile(nil, nil, 0)
	if _, err := os.Lstat(filepath.Join(r.docs, "b.txt")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a cleared plan left a decoy: %v", err)
	}
	r.m.Check()
	if evs := r.events(); len(evs) != 0 || len(r.m.States()) != 0 || len(r.m.Paths()) != 0 {
		t.Fatalf("removal emitted %+v, states %v", evs, r.m.States())
	}
}

func TestRenamedPlacementMovesTheDecoy(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	r.place(t, placement("p1", "b.txt", "shared"))
	if _, err := os.Lstat(filepath.Join(r.docs, "a.txt")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("old decoy left behind: %v", err)
	}
	r.wantPresent(t, filepath.Join(r.shared, "b.txt"))
	if len(r.events()) != 0 {
		t.Fatalf("%+v", r.events())
	}
}

func TestUnsafeNamesAreRefused(t *testing.T) {
	r := newRig(t)
	bad := []string{"a/b.txt", `a\b.txt`, "../x.txt", "..", "x..txt", ".hidden", "", strings.Repeat("a", 81), "a:b"}
	var ps []wire.Placement
	for i, name := range bad {
		ps = append(ps, placement("p"+string(rune('a'+i)), name, "documents"))
	}
	ps = append(ps, placement("pz", "ok.txt", "nowhere"))
	r.place(t, ps...)
	for _, p := range ps {
		st := r.state(t, p.ID)
		if st.State != "failed" || st.Reason == "" {
			t.Errorf("%q in %q: %+v", p.FileName, p.FileLocation, st)
		}
	}
	if len(r.m.Paths()) != 0 {
		t.Fatalf("refused placements have paths: %v", r.m.Paths())
	}
	if entries, _ := os.ReadDir(r.docs); len(entries) != 0 {
		t.Fatalf("something was written: %v", entries)
	}
	r.m.Check()
	if len(r.events()) != 0 {
		t.Fatalf("%+v", r.events())
	}
}

func TestDuplicatePathAndMissingAssetFail(t *testing.T) {
	r := newRig(t)
	noAsset := placement("p3", "c.txt", "documents")
	noAsset.Asset = "gone"
	r.place(t, placement("p1", "a.txt", "documents"), placement("p2", "a.txt", "documents"), noAsset)
	if st := r.state(t, "p1"); st.State != "present" {
		t.Fatalf("p1: %+v", st)
	}
	for _, id := range []string{"p2", "p3"} {
		if st := r.state(t, id); st.State != "failed" || st.Reason == "" {
			t.Fatalf("%s: %+v", id, st)
		}
	}
}

func TestStatesAreCappedForTheReport(t *testing.T) {
	r := newRig(t)
	var ps []wire.Placement
	for i := range maxReported + 5 {
		ps = append(ps, placement("p"+strings.Repeat("x", i/26)+string(rune('a'+i%26)), "", "documents"))
	}
	r.place(t, ps...)
	if n := len(r.m.States()); n != maxReported {
		t.Fatalf("%d states reported", n)
	}
}

func TestPlannedIsWhetherAnyPlacementIsServed(t *testing.T) {
	r := newRig(t)
	if r.m.Planned() {
		t.Fatal("planned before any plan")
	}
	r.place(t, placement("p1", "bad/name", "documents")) // refused, still planned
	if !r.m.Planned() {
		t.Fatal("a refused placement is still planned")
	}
	r.m.Reconcile(nil, nil, 8)
	if r.m.Planned() {
		t.Fatal("planned after the plan dropped every placement")
	}
}

func TestWatchingIsTheWatchingState(t *testing.T) {
	for _, s := range allWatchStatuses {
		m := watchMachine{status: s}
		got := Watching(m.report())
		if got != (s == watchWatching) {
			t.Errorf("%s: %v", s, got)
		}
	}
}

// --- opens ----------------------------------------------------------------

func TestOpenedIsRateCappedPerFile(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"), placement("p2", "b.txt", "documents"))
	path := r.m.Paths()["p1"]
	alt := path
	if runtime.GOOS == "windows" {
		alt = strings.ToUpper(path) // Windows paths compare without case
	}
	actor := wire.Actor{User: "1000", Process: strings.Repeat("p", 300), Pid: 4242}
	for range 100 {
		r.m.Opened(alt, actor)
	}
	r.m.Opened(r.m.Paths()["p2"], wire.Actor{Pid: 1})
	r.m.Opened(filepath.Join(r.docs, "other.txt"), actor) // not a decoy
	evs := r.events()
	if len(evs) != 2 {
		t.Fatalf("want the first open of each file, got %d: %+v", len(evs), evs)
	}
	ev := evs[0]
	if ev.Action != "read" || ev.Outcome != "opened" || ev.Peer != "127.0.0.1" || *ev.Placement != "p1" ||
		ev.Actor == nil || ev.Actor.User != "1000" || ev.Actor.Pid != 4242 || len([]rune(ev.Actor.Process)) != 120 {
		t.Fatalf("bad open event %+v %+v", ev, ev.Actor)
	}
	r.advance(30 * time.Second)
	r.m.Check()
	if len(r.events()) != 2 {
		t.Fatal("summary before the minute is up")
	}
	r.advance(31 * time.Second)
	r.m.Check()
	evs = r.events()
	if len(evs) != 3 || *evs[2].Placement != "p1" || evs[2].Action != "read" || evs[2].Actor == nil ||
		*evs[2].Actor != (wire.Actor{User: "1000", Process: "+99 more"}) {
		t.Fatalf("want one summary of 99, got %+v", evs[2:])
	}
	// The summary holds the window: another open is counted, not emitted.
	r.m.Opened(path, actor)
	if len(r.events()) != 3 {
		t.Fatal("open inside the summary's window was emitted")
	}
	r.advance(61 * time.Second)
	r.m.Check()
	if evs := r.events(); len(evs) != 4 || *evs[3].Actor != (wire.Actor{User: "1000", Process: "+1 more"}) {
		t.Fatalf("%+v", evs[3:])
	}
	r.advance(61 * time.Second)
	r.m.Check()
	r.m.Opened(path, actor) // a quiet minute passed: a new first open
	if evs := r.events(); len(evs) != 5 || evs[4].Actor.Pid != 4242 {
		t.Fatalf("%+v", evs[4:])
	}
}

// A colleague opens the bait, and half a minute later somebody else does: the
// second one was once "+1 more", without a name.
func TestASecondReaderWithinTheMinuteIsNamedAndRepeatsKeepTheirName(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	colleague, other, gone := wire.Actor{User: "j.doe", Process: "cat", Pid: 1}, wire.Actor{User: "svc-web", Process: "sh", Pid: 2}, wire.Actor{Pid: 3}
	r.m.Opened(path, colleague)
	r.advance(30 * time.Second)
	r.m.Opened(path, other)
	r.m.Opened(path, colleague)
	r.m.Opened(path, gone) // A program that ended before it could be looked at.
	r.m.Opened(path, gone)
	evs := r.events()
	if len(evs) != 3 || *evs[0].Actor != colleague || *evs[1].Actor != other || *evs[2].Actor != gone {
		t.Fatalf("want each reader once: %+v", evs)
	}
	r.advance(31 * time.Second)
	r.m.Check()
	r.advance(30 * time.Second)
	r.m.Check()
	evs = r.events()[3:]
	if len(evs) != 2 || *evs[0].Actor != (wire.Actor{User: "j.doe", Process: "+1 more"}) || *evs[1].Actor != (wire.Actor{Process: "+1 more"}) {
		t.Fatalf("want the repeats with their reader's name: %+v", evs)
	}
}

// Whoever reads a file thousands of times a minute costs no more than a count,
// which names nobody, and every open is accounted for.
func TestAHammeredFileIsOnlyCounted(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path, asked := r.m.Paths()["p1"], 0
	id := r.m.ledger.records[pathKey(path)].ID
	for i := range 5000 {
		r.m.OpenedFile(id, func() wire.Actor { asked++; return wire.Actor{User: fmt.Sprintf("u%d", i%100), Process: "x"} })
	}
	if evs := r.events(); asked != askedMax || len(evs) != readersMax+1 {
		t.Fatalf("asked %d times, %d events", asked, len(evs))
	}
	r.advance(61 * time.Second)
	r.m.Check()
	total := readersMax + 1
	for _, ev := range r.events()[readersMax+1:] {
		var n int
		fmt.Sscanf(ev.Actor.Process, "+%d more", &n)
		total += n
	}
	if total != 5000 {
		t.Fatalf("%d of 5000 opens are accounted for", total)
	}
	r.advance(61 * time.Second)
	r.m.Check()
	r.m.Opened(path, wire.Actor{User: "late", Pid: 9})
	if evs := r.events(); evs[len(evs)-1].Actor.User != "late" {
		t.Fatalf("a new reader after a quiet minute is not named: %+v", evs[len(evs)-1].Actor)
	}
}

// --- ownership ------------------------------------------------------------

// restart is a fresh manager on the same folders and ledger, as after an
// agent restart.
func (r *rig) restart() {
	r.m = New(r.shared, r.ledger, r.sink, r.clock)
	r.m.dirs[locationDocuments] = r.docs
}

func TestForeignFileIsNeverOverwritten(t *testing.T) {
	r := newRig(t)
	path := filepath.Join(r.docs, "a.txt")
	if err := os.WriteFile(path, []byte("someone's notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Lstat(path)
	r.place(t, placement("p1", "a.txt", "documents"))
	if st := r.state(t, "p1"); st != (wire.FileState{State: "failed", Reason: "name in use"}) {
		t.Fatalf("%+v", st)
	}
	r.m.Check()
	r.m.Check()
	after, _ := os.Lstat(path)
	if raw, _ := os.ReadFile(path); string(raw) != "someone's notes" || !os.SameFile(before, after) {
		t.Fatalf("foreign file touched: %q", raw)
	}
	if len(r.events()) != 0 || len(r.m.Paths()) != 0 {
		t.Fatalf("events %+v, paths %v", r.events(), r.m.Paths())
	}
	r.m.Opened(path, wire.Actor{Pid: 1})
	if len(r.events()) != 0 {
		t.Fatal("an open of someone else's file was reported")
	}
	// Dropping the placement leaves the foreign file where it is.
	r.m.Reconcile(nil, nil, 0)
	if raw, _ := os.ReadFile(path); string(raw) != "someone's notes" {
		t.Fatalf("foreign file removed or changed: %q", raw)
	}
	// Once it is gone, the next check places the decoy.
	r.place(t, placement("p1", "a.txt", "documents"))
	os.Remove(path)
	r.m.Check()
	if st := r.state(t, "p1"); st.State != "present" || len(r.events()) != 0 {
		t.Fatalf("%+v %+v", st, r.events())
	}
	r.wantPresent(t, path)
}

func TestRestartReadoptsOwnDecoy(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"), placement("p2", "b.txt", "documents"))
	r.restart()
	r.m.Reconcile([]wire.Placement{placement("p1", "a.txt", "documents")}, map[string]string{"a1": "updated"}, 8)
	if st := r.state(t, "p1"); st.State != "present" {
		t.Fatalf("own decoy not taken back: %+v", st)
	}
	if raw, _ := os.ReadFile(filepath.Join(r.docs, "a.txt")); string(raw) != "updated" {
		t.Fatalf("content %q", raw)
	}
	// The decoy planned before the restart and dropped since is removed.
	if _, err := os.Lstat(filepath.Join(r.docs, "b.txt")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stale own decoy left: %v", err)
	}
	if len(r.events()) != 0 {
		t.Fatalf("%+v", r.events())
	}
}

func TestRestartDoesNotAdoptAChangedFile(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	r.restart()
	// While the agent was down someone replaced the decoy with their own
	// file: another file (written beside it, so it cannot reuse the decoy's
	// inode) with other content.
	if err := os.WriteFile(path+".new", []byte("mine now"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	r.place(t, placement("p1", "a.txt", "documents"))
	if st := r.state(t, "p1"); st.Reason != "name in use" {
		t.Fatalf("%+v", st)
	}
	if len(r.events()) != 0 {
		t.Fatalf("%+v", r.events())
	}
	r.m.Reconcile(nil, nil, 0)
	if raw, _ := os.ReadFile(path); string(raw) != "mine now" {
		t.Fatalf("%q", raw)
	}
}

func TestRestartKeepsAnIntactDecoyWithoutEvent(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	r.restart()
	r.place(t, placement("p1", "a.txt", "documents"))
	if st := r.state(t, "p1"); st != (wire.FileState{State: "present"}) || len(r.events()) != 0 {
		t.Fatalf("%+v %+v", st, r.events())
	}
	r.wantPresent(t, path)
}

func TestRestartReportsAndRestoresADecoyEditedWhileDown(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	r.restart()
	// Edited in place while the agent was down: the same file, new content.
	if err := os.WriteFile(path, []byte("edited while down"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.place(t, placement("p1", "a.txt", "documents"))
	r.wantOneDrift(t, "modify")
	if st := r.state(t, "p1"); st != (wire.FileState{State: "present"}) {
		t.Fatalf("%+v", st)
	}
	r.wantPresent(t, path)
	r.m.Check()
	if len(r.events()) != 1 {
		t.Fatalf("%+v", r.events())
	}
}

func TestRestartReportsAndRestoresADecoyDeletedWhileDown(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	r.restart()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	r.place(t, placement("p1", "a.txt", "documents"))
	r.wantOneDrift(t, "delete")
	if st := r.state(t, "p1"); st != (wire.FileState{State: "present"}) {
		t.Fatalf("%+v", st)
	}
	r.wantPresent(t, path)
}

func TestSharedWithoutFolderUsesDocuments(t *testing.T) {
	r := newRig(t)
	r.m = New("", r.ledger, r.sink, r.clock)
	r.m.dirs[locationDocuments] = r.docs
	r.place(t, placement("p1", "a.txt", "shared"))
	if got := r.m.Paths()["p1"]; got != filepath.Join(r.docs, "a.txt") {
		t.Fatalf("path %q", got)
	}
	r.wantPresent(t, filepath.Join(r.docs, "a.txt"))
}

// --- review fixes -----------------------------------------------------------

// failRename makes the next n renames fail.
func (r *rig) failRename(n int) {
	r.m.rename = func(from, to string) error {
		if n > 0 {
			n--
			return errors.New("injected rename failure")
		}
		return os.Rename(from, to)
	}
}

func TestFailedRestoreRetriesAsRestore(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	os.Remove(path)
	r.failRename(1)
	r.m.Check()
	r.wantOneDrift(t, "delete")
	if st := r.state(t, "p1"); st != (wire.FileState{State: "failed", Reason: reasonWrite}) {
		t.Fatalf("%+v", st)
	}
	if _, ok := r.m.Paths()["p1"]; ok {
		t.Fatal("a decoy that is not in place is still watched")
	}
	// Whatever appears meanwhile at the agent's own path is restored over:
	// the retry is a restore, not a placement that would call it someone else's.
	if err := os.WriteFile(path, []byte("planted"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.m.Check()
	if st := r.state(t, "p1"); st.State != "present" {
		t.Fatalf("retry did not restore: %+v", st)
	}
	r.wantPresent(t, path)
	if len(r.events()) != 1 {
		t.Fatalf("the retry emitted again: %+v", r.events())
	}
}

func TestUnreadableDecoyCountsAsModifyAfterTwoChecks(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	locked := true
	r.m.open = func(path string) (*probe, error) {
		if locked {
			return nil, errors.New("injected: file locked")
		}
		return openProbe(path)
	}
	r.m.Check()
	if len(r.events()) != 0 {
		t.Fatalf("one unreadable check is not drift: %+v", r.events())
	}
	r.failRename(2)
	r.m.Check()
	r.wantOneDrift(t, "modify")
	if st := r.state(t, "p1"); st != (wire.FileState{State: "failed", Reason: reasonLocked}) {
		t.Fatalf("%+v", st)
	}
	r.m.Check() // retried as a restore, fails again: still locked, no second event
	if st := r.state(t, "p1"); st != (wire.FileState{State: "failed", Reason: reasonLocked}) || len(r.events()) != 1 {
		t.Fatalf("%+v %+v", st, r.events())
	}
	r.m.Check() // the restore succeeds
	locked = false
	if st := r.state(t, "p1"); st.State != "present" || len(r.events()) != 1 {
		t.Fatalf("%+v %+v", st, r.events())
	}
	r.m.Check()
	if len(r.events()) != 1 {
		t.Fatalf("%+v", r.events())
	}
}

func TestPlanChangeReportsDriftBeforeRewriting(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	os.WriteFile(path, []byte("tampered"), 0o644)
	r.m.Reconcile([]wire.Placement{placement("p1", "a.txt", "documents")}, map[string]string{"a1": "v2"}, 8)
	r.wantOneDrift(t, "modify") // carries revision 7, under which the tampered decoy was served
	if raw, _ := os.ReadFile(path); string(raw) != "v2" {
		t.Fatalf("%q", raw)
	}
}

func TestProbeRefusesLinksAndFolders(t *testing.T) {
	dir := t.TempDir()
	if _, err := openProbe(dir); !errors.Is(err, errNotRegular) {
		t.Fatalf("folder: %v", err)
	}
	target := filepath.Join(dir, "target.txt")
	os.WriteFile(target, []byte("x"), 0o600)
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	if p, err := openProbe(link); !errors.Is(err, errNotRegular) {
		if p != nil {
			p.close()
		}
		t.Fatalf("symlink was opened: %v", err)
	}
	p, err := openProbe(target)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	if p.size != 1 || p.id == "" {
		t.Fatalf("%+v", p)
	}
}

func TestPidOutOfRangeIsDropped(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	pids := []int{-1}
	// Past maxPid only where int is 64-bit; built at run time so 32-bit
	// builds compile.
	if big := int64(1) << 40; int64(int(big)) == big {
		pids = append(pids, int(big))
	}
	for i, pid := range pids {
		r.advance(61 * time.Second)
		r.m.Check()
		r.m.Opened(r.m.Paths()["p1"], wire.Actor{Process: "x", Pid: pid})
		if evs := r.events(); len(evs) != i+1 || evs[i].Actor.Pid != 0 {
			t.Fatalf("pid %d: %+v", pid, evs)
		}
	}
}

func TestUnsavedLedgerFailsThePlacement(t *testing.T) {
	r := newRig(t)
	r.ledger = filepath.Join(t.TempDir(), "missing", "decoys.json")
	r.restart()
	r.place(t, placement("p1", "a.txt", "documents"))
	if st := r.state(t, "p1"); st != (wire.FileState{State: "failed", Reason: reasonLedger}) {
		t.Fatalf("%+v", st)
	}
	if entries, _ := os.ReadDir(r.docs); len(entries) != 0 {
		t.Fatalf("an unrecorded decoy was written: %v", entries)
	}
}

func TestReparseTagClassifier(t *testing.T) {
	for tag, refused := range map[uint32]bool{
		0xA000000C: true,  // IO_REPARSE_TAG_SYMLINK
		0xA0000003: true,  // IO_REPARSE_TAG_MOUNT_POINT (junction)
		0x9000001A: false, // IO_REPARSE_TAG_CLOUD (OneDrive)
		0x80000013: false, // IO_REPARSE_TAG_DEDUP
	} {
		if isNameSurrogate(tag) != refused {
			t.Errorf("tag %#x: refused=%v", tag, !refused)
		}
	}
}

func TestPlanChangeOnUnreadableDecoyWaitsForCheck(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	locked := true
	r.m.open = func(p string) (*probe, error) {
		if locked {
			return nil, errors.New("injected: file locked")
		}
		return openProbe(p)
	}
	r.m.Reconcile([]wire.Placement{placement("p1", "a.txt", "documents")}, map[string]string{"a1": "v2"}, 8)
	if raw, _ := os.ReadFile(path); string(raw) != body {
		t.Fatalf("an unreadable decoy was overwritten: %q", raw)
	}
	if len(r.events()) != 0 || r.state(t, "p1").State != "present" {
		t.Fatalf("%+v %+v", r.events(), r.m.States())
	}
	locked = false
	r.m.Check()
	if raw, _ := os.ReadFile(path); string(raw) != "v2" || len(r.events()) != 0 {
		t.Fatalf("content %q events %+v", raw, r.events())
	}
	r.m.Check()
	if len(r.events()) != 0 {
		t.Fatalf("the rewrite was taken for drift: %+v", r.events())
	}
}

func TestPlanChangeOnUnreadableDecoyCountsTowardLocked(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	r.m.open = func(string) (*probe, error) { return nil, errors.New("injected: file locked") }
	r.m.Reconcile([]wire.Placement{placement("p1", "a.txt", "documents")}, map[string]string{"a1": "v2"}, 8)
	r.m.Check() // second unreadable pass: modify once, restored with the new content
	if evs := r.events(); len(evs) != 1 || evs[0].Action != "modify" || evs[0].Revision != 8 {
		t.Fatalf("%+v", evs)
	}
	if raw, _ := os.ReadFile(r.m.Paths()["p1"]); string(raw) != "v2" {
		t.Fatalf("%q", raw)
	}
}

func TestPlanRevertWhileUnreadableDropsPendingContent(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	locked := true
	r.m.open = func(p string) (*probe, error) {
		if locked {
			return nil, errors.New("injected: file locked")
		}
		return openProbe(p)
	}
	r.m.Reconcile([]wire.Placement{placement("p1", "a.txt", "documents")}, map[string]string{"a1": "v2"}, 8)
	r.m.Reconcile([]wire.Placement{placement("p1", "a.txt", "documents")}, assets(), 9) // back to v1
	locked = false
	r.m.Check()
	if raw, _ := os.ReadFile(path); string(raw) != body {
		t.Fatalf("content of a reverted plan change was written: %q", raw)
	}
	if len(r.events()) != 0 {
		t.Fatalf("%+v", r.events())
	}
}

func TestUnsupportedWatcherIsUnavailable(t *testing.T) {
	w := newUnsupportedWatcher()
	for range 2 {
		if st := w.Watch(map[string]string{"p1": "x"}); st != (wire.WatchState{State: "unavailable", Reason: reasonUnsupported}) {
			t.Fatalf("%+v", st)
		}
	}
	w.Close()
	if w.st.status != watchOff {
		t.Fatalf("closed watcher is %s", w.st.status)
	}
}

// Every write makes a new file: the prepare hook sees each one, at its temp
// path in the decoy's folder and with the identity recorded, before the rename.
func TestPrepareSeesEveryNewDecoy(t *testing.T) {
	r := newRig(t)
	type call struct{ path, id string }
	var got []call
	r.m.setPrepare(func(tmp, id string) {
		if _, err := os.Lstat(tmp); err != nil {
			t.Errorf("temp file missing: %v", err)
		}
		got = append(got, call{tmp, id})
	})
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	check := func(n int) {
		t.Helper()
		rec, _ := r.m.ledger.get(pathKey(path))
		if len(got) != n || got[n-1].id != rec.ID || got[n-1].path == path || filepath.Dir(got[n-1].path) != filepath.Dir(path) {
			t.Fatalf("%+v (recorded %s)", got, rec.ID)
		}
	}
	check(1)
	os.Remove(path)
	r.m.Check() // restore
	check(2)
}

// The manager refuses a report whose watch block has a reason in any state
// but unavailable.
func TestWireKeepsAReasonOnlyWhenUnavailable(t *testing.T) {
	if got := Wire(wire.WatchState{State: "starting", Reason: "x"}); got != (wire.WatchState{State: "starting"}) {
		t.Fatalf("%+v", got)
	}
	un := wire.WatchState{State: "unavailable", Reason: "x"}
	if got := Wire(un); got != un {
		t.Fatalf("%+v", got)
	}
}

func TestADecoyFileLooksSavedLongAgoAndKeepsItsDate(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "Payroll Q3.txt", "documents"))
	path := filepath.Join(r.docs, "Payroll Q3.txt")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	age := time.Since(fi.ModTime())
	if age < 19*24*time.Hour || age > 402*24*time.Hour {
		t.Fatalf("dated %v ago", age)
	}
	// Removed and restored, it carries the same date.
	os.Remove(path)
	r.m.Check()
	again, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !again.ModTime().Equal(fi.ModTime()) {
		t.Fatalf("restored as %v, was %v", again.ModTime(), fi.ModTime())
	}
	other := agedTime(filepath.Join(r.docs, "keys.txt"), []byte("x"), time.Now())
	if other.Equal(fi.ModTime()) {
		t.Fatal("two decoys share a date")
	}
}

// WIRE-003: on Linux the documents folder (/srv/share) is made when its parent
// exists, so the default plan's files land on a fresh server.
func TestDocumentsFolderIsMadeWhenItsParentExists(t *testing.T) {
	if !createDocuments {
		t.Skip("the documents folder always exists on this OS")
	}
	r := newRig(t)
	r.m.dirs[locationDocuments] = filepath.Join(r.docs, "share")
	r.place(t, placement("p1", "a.txt", "documents"))
	if st := r.state(t, "p1"); st != (wire.FileState{State: "present"}) {
		t.Fatalf("want present, got %+v", st)
	}
	r.wantPresent(t, filepath.Join(r.docs, "share", "a.txt"))
}

// A manager cannot have a program placed. A decoy that stood before the agent
// had this limit stays as it was, and only as it was.
func TestAProgramIsNotPlacedAndAnEarlierDecoyStays(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "Payroll.exe", "documents"))
	if st := r.state(t, "p1"); st != (wire.FileState{State: "failed", Reason: reasonNotAllowed}) {
		t.Fatalf("%+v", st)
	}
	if entries, _ := os.ReadDir(r.docs); len(entries) != 0 {
		t.Fatalf("written: %v", entries)
	}
	bat := []string{".bat"}
	for _, e := range bat {
		delete(programs, e) // The agent of before.
	}
	r.place(t, placement("p2", "restore.bat", "documents"))
	path := r.m.Paths()["p2"]
	r.wantPresent(t, path)
	for _, e := range bat {
		programs[e] = true
	}
	r.restart()
	r.place(t, placement("p2", "restore.bat", "documents"))
	if st := r.state(t, "p2"); st.State != "present" {
		t.Fatalf("an earlier decoy: %+v", st)
	}
	r.m.Reconcile([]wire.Placement{placement("p2", "restore.bat", "documents")}, map[string]string{"a1": "format c:"}, 8)
	if raw, _ := os.ReadFile(path); string(raw) != body {
		t.Fatalf("its content became %q", raw)
	}
}

// A count says when the last opening it holds happened, not when it was sent: the
// manager must not take it for a new opening of an incident that was closed since.
func TestACountIsDatedWithTheLastOpeningItHolds(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path, who := r.m.Paths()["p1"], wire.Actor{User: "j.doe", Process: "cat", Pid: 1}
	r.m.Opened(path, who)
	r.advance(5 * time.Second)
	r.m.Opened(path, who)
	r.advance(5 * time.Second)
	r.m.Opened(path, who)
	last := r.m.clock().UTC()
	r.advance(51 * time.Second)
	r.m.Check()
	evs := r.events()
	if len(evs) != 2 || evs[1].Actor.Process != "+2 more" || !evs[1].Observed.Equal(last) {
		t.Fatalf("want +2 more at %s, got %+v", last, evs)
	}
}
