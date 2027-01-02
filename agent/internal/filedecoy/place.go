package filedecoy

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

const (
	locationDocuments = "documents"
	locationShared    = "shared"

	// peer is the address every file event carries: the host itself.
	peer = "127.0.0.1"

	// CheckInterval is how often the agent runs Check.
	CheckInterval = 30 * time.Second

	// openWindow is the per-file cap on open events: the first open, then
	// at most one summary per window.
	openWindow = time.Minute

	// maxUnverified is how many checks in a row may fail to read a decoy
	// before it counts as modified: a file kept locked must not hide drift.
	maxUnverified = 2

	// maxReported is the most file states a sync report may carry.
	maxReported = 64

	// maxActor is the manager's Short limit for actor strings, in characters;
	// maxPid is its limit for the pid.
	maxActor = 120
	maxPid   = 1<<31 - 1

	reasonBadName     = "invalid file name"
	reasonBadLocation = "unknown location"
	reasonNoAsset     = "asset missing from plan"
	reasonDuplicate   = "another placement uses this file"
	reasonInUse       = "name in use"
	reasonLocked      = "file locked"
	reasonLedger      = "ledger not saved"
	reasonMissing     = "location folder missing"
	reasonNotWritable = "location folder not writable"
	reasonWrite       = "write failed"
	reasonNotAllowed  = "refused by this agent: a file that can run a program"
)

// fileName is the manager's file-name rule; ".." is refused separately.
var fileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$`)

var (
	// errInUse means a file the agent did not place stands at a decoy's path.
	errInUse = errors.New("filedecoy: a file the agent did not place is in the way")
	// errLedger means the decoy could not be recorded, so it was not placed.
	errLedger = errors.New("filedecoy: the decoy ledger could not be saved")
)

// Manager keeps the plan's decoy files in place. Its methods are safe for
// concurrent use: the agent loop calls Reconcile and Check, watchers call
// Opened.
//
// It only ever writes over, or deletes, a file it placed itself: the ledger
// records the identity and hash of every decoy it wrote, across restarts.
type Manager struct {
	sink  func(wire.Event)
	clock func() time.Time

	// open and rename are the file system; tests inject failures.
	open   func(path string) (*probe, error)
	rename func(from, to string) error

	mu       sync.Mutex
	dirs     map[string]string // location to folder; tests replace entries
	revision int
	files    map[string]*file // by placement id
	ledger   *ledger

	// prepare, when set, is called with every decoy written (its temp
	// file's path and identity) before it is renamed into place, so what a
	// watcher sets on the file holds from the decoy's first moment: every
	// write, restores included, makes a new file. It is best effort, runs
	// with the lock held and must not call back into the manager.
	prepare func(tmpPath, id string)
}

// file is one placement's decoy. path is empty when the placement was refused.
type file struct {
	id       string
	listener string
	path     string
	content  []byte
	sum      [sha256.Size]byte

	status status
	reason string      // set only while failed
	mode   fs.FileMode // the mode as last written

	// unverified counts the checks in a row that could not read the decoy;
	// zero once a check reads it.
	unverified int

	// pending is plan content not yet written because the decoy could not be
	// read when the plan changed; nil otherwise.
	pending *pendingContent

	opens readers // who opened it within the last minute
}

// readers is each user's open window on one file, by name; "" is whoever could
// not be named. Each has a window of their own: a second person within the
// first one's minute is the one that matters.
type readers struct {
	windows map[string]*openWindowState
	asked   int // Opens whose reader was looked up since the oldest window began.
}

const (
	readersMax = 32  // Windows a file has at once; further users share the unnamed one.
	askedMax   = 500 // Past this a file is being hammered: its opens are only counted.
)

// openWindowState counts the opens suppressed since the window began.
type openWindowState struct {
	until time.Time
	more  int
	last  time.Time // of the last opening counted in more
}

// New returns a manager. `shared` files go in sharedDir, or with the
// `documents` files when sharedDir is empty. ledgerPath is where the placed
// decoys are recorded. sink receives drift and open events; it is called with
// the manager's lock held and must not call back into it. clock is time.Now
// outside tests.
func New(sharedDir, ledgerPath string, sink func(wire.Event), clock func() time.Time) *Manager {
	return &Manager{
		sink:   sink,
		clock:  clock,
		open:   openProbe,
		rename: os.Rename,
		dirs:   map[string]string{locationDocuments: documentsDir, locationShared: sharedDir},
		files:  map[string]*file{},
		ledger: openLedger(ledgerPath),
	}
}

// Reconcile makes the decoys match placements: it writes new ones, rewrites
// those whose content changed, and deletes the agent's own decoys that are no
// longer planned (including ones recorded before a restart), emitting no
// event for any of it. A decoy that drifted since the last check, or while
// the agent was down, is reported before it is rewritten. Placements it
// cannot serve are kept as failed with a reason.
func (m *Manager) Reconcile(placements []wire.Placement, assets map[string]string, revision int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// The new revision applies once every update is done: drift found while
	// updating was served under the previous one.
	next := map[string]*file{}
	wanted := map[string]bool{}
	for _, p := range placements {
		if _, dup := next[p.ID]; dup {
			continue
		}
		f := &file{id: p.ID, listener: p.Listener, status: absent}
		path, reason := m.resolve(p)
		content, ok := assets[p.Asset]
		switch {
		case reason != "":
		case !ok:
			reason = reasonNoAsset
		case wanted[pathKey(path)]:
			reason = reasonDuplicate
		default:
			wanted[pathKey(path)] = true
			f.path, f.content, f.sum = path, []byte(content), sha256.Sum256([]byte(content))
		}
		old := m.files[p.ID]
		if old != nil && old.path != "" && old.path == f.path {
			old.listener = f.listener
			if bytes.Equal(old.content, f.content) {
				// The plan is back to what stands on disk: drop any content
				// held back while the decoy was unreadable.
				old.pending = nil
			} else {
				m.update(old, f.content, f.sum)
			}
			next[p.ID] = old
			continue
		}
		if reason != "" {
			m.step(f, writeFailed, reason)
		}
		next[p.ID] = f
	}
	m.files = next
	m.revision = revision
	for key, rec := range m.ledger.all() {
		if !wanted[key] {
			m.unplace(key, rec)
		}
	}
	for _, f := range m.sorted() {
		if f.status == absent {
			m.place(f)
		}
	}
}

// place writes an absent decoy. Where the ledger records a decoy of the
// agent's at its path from before a restart, one deleted since, or the same
// file changed since, is drift: it is reported under the current revision and
// restored. One that is intact is placed; another file there, or one that
// cannot be told apart, is left alone as "name in use".
func (m *Manager) place(f *file) {
	if rec, ok := m.ledger.get(pathKey(f.path)); ok {
		switch m.standing(rec) {
		case standingGone:
			m.repair(f, "delete", "")
			return
		case standingChanged:
			m.repair(f, "modify", "")
			return
		}
	}
	m.write(f, placed, "")
}

// update gives f new content. A present decoy is first checked against the
// old content, so drift since the last check is still reported (under the
// revision it was served with), then rewritten. A present decoy that cannot
// be read keeps its file and old content: the read failure counts as one
// unverified pass, and Check writes the new content once it can tell intact
// from drifted. A failed decoy gets the new content on its next retry.
func (m *Manager) update(f *file, content []byte, sum [sha256.Size]byte) {
	if f.status != present {
		f.content, f.sum, f.pending = content, sum, nil
		return
	}
	action, read := m.inspect(f)
	if !read {
		f.unverified++
		f.pending = &pendingContent{content: content, sum: sum}
		return
	}
	f.unverified = 0
	f.content, f.sum, f.pending = content, sum, nil
	if action != "" {
		m.repair(f, action, "")
		return
	}
	m.write(f, rewritten, "")
}

// Check runs one drift pass: a changed decoy emits one event and is
// restored, a failed one is retried as a placement or a restore as its state
// says, and finished open windows are summarised.
func (m *Manager) Check() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()
	for _, f := range m.sorted() {
		m.closeWindow(f, now)
		switch f.status {
		case failedToPlace:
			if f.path != "" {
				m.write(f, placed, "")
			}
		case failedToRestore:
			// A locked file stays "file locked" until it is restored.
			keep := ""
			if f.reason == reasonLocked {
				keep = reasonLocked
			}
			m.write(f, restored, keep)
		case present:
			action, read := m.inspect(f)
			if read {
				f.unverified = 0
			} else if f.unverified++; f.unverified >= maxUnverified {
				m.takePending(f)
				m.repair(f, "modify", reasonLocked)
				continue
			}
			switch {
			case action != "":
				m.takePending(f)
				m.repair(f, action, "")
			case read && m.takePending(f):
				m.write(f, rewritten, "")
			}
		}
	}
}

// takePending makes content held back by update current, and reports
// whether there was any.
func (m *Manager) takePending(f *file) bool {
	if f.pending == nil {
		return false
	}
	f.content, f.sum, f.pending = f.pending.content, f.pending.sum, nil
	return true
}

// repair reports drift on a present decoy once and restores it. failReason,
// when set, replaces the reason of a failed restore.
func (m *Manager) repair(f *file, action, failReason string) {
	f.unverified = 0
	m.step(f, driftSeen, "")
	m.emit(f, action, "drifted", nil)
	m.step(f, restoreBegun, "")
	m.write(f, restored, failReason)
}

// States is each placement's state for the sync report, at most maxReported
// of them in placement-id order.
func (m *Manager) States() map[string]wire.FileState {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]wire.FileState{}
	for _, f := range m.sorted() {
		if len(out) == maxReported {
			break
		}
		out[f.id] = wire.FileState{State: f.status.wire(), Reason: f.reason}
	}
	return out
}

// Planned reports whether the plan has any decoy file placement, served or
// refused: the file surface is in use, so its states and the watcher's are
// reported.
func (m *Manager) Planned() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.files) > 0
}

// Paths is the absolute path of every decoy that is in place, by placement
// id, for the open watchers. A failed file is left out: what stands at its
// path may not be the agent's, and opens of someone else's file are never
// reported.
func (m *Manager) Paths() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]string{}
	for id, f := range m.files {
		if f.status == present {
			out[id] = f.path
		}
	}
	return out
}

// Opened reports that actor opened path. Watchers call it. A path that is no
// decoy in place is ignored. Per file and user, the first open emits a read
// event; their further opens within openWindow are counted and summarised by
// Check when it ends.
func (m *Manager) Opened(path string, actor wire.Actor) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := pathKey(filepath.Clean(path))
	m.opened(func(f *file) bool { return pathKey(f.path) == key }, func() wire.Actor { return actor })
}

// OpenedFile is Opened for a watcher that knows the opened file by identity
// (as handleID gives it) rather than by path: it matches the decoy the agent
// recorded with that identity, however the file was reached. actor is called
// for every open but those of a file that is being hammered (askedMax).
func (m *Manager) OpenedFile(id string, actor func() wire.Actor) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.opened(func(f *file) bool {
		rec, ok := m.ledger.get(pathKey(f.path))
		return ok && rec.ID == id
	}, actor)
}

// isDecoy reports whether id (as handleID gives it) is a decoy in place, so a
// watcher changes nothing on a file that took a decoy's path.
func (m *Manager) isDecoy(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.files {
		if rec, ok := m.ledger.get(pathKey(f.path)); f.status == present && ok && rec.ID == id {
			return true
		}
	}
	return false
}

// setPrepare installs the prepare hook.
func (m *Manager) setPrepare(fn func(tmpPath, id string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prepare = fn
}

// opened records an open of the present decoy that is, applying the per-file
// cap. The caller holds the lock.
func (m *Manager) opened(is func(*file) bool, actor func() wire.Actor) {
	for _, f := range m.files {
		if f.status != present || !is(f) {
			continue
		}
		now := m.clock()
		m.closeWindow(f, now)
		if f.opens.asked >= askedMax {
			// Counted for nobody: it need not be the same reader.
			if f.opens.windows[""] == nil {
				f.opens.windows[""] = &openWindowState{until: now.Add(openWindow)}
			}
			f.opens.windows[""].count(now)
			return
		}
		f.opens.asked++
		who := actor()
		a := wire.Actor{User: short(who.User), Process: short(who.Process)}
		name := a.User
		if f.opens.windows[name] == nil && len(f.opens.windows) >= readersMax {
			name = ""
		}
		if w := f.opens.windows[name]; w != nil {
			w.count(now)
			return
		}
		if who.Pid > 0 && who.Pid <= maxPid {
			a.Pid = who.Pid
		}
		m.emit(f, "read", "opened", &a)
		if f.opens.windows == nil {
			f.opens.windows = map[string]*openWindowState{}
		}
		f.opens.windows[name] = &openWindowState{until: now.Add(openWindow)}
		return
	}
}

// count takes one more opening into the window, at now.
func (w *openWindowState) count(now time.Time) {
	w.more++
	w.last = now
}

// closeWindow ends the open windows of f that have run out. Suppressed opens
// are summarised in one event for each user, which starts their next window.
func (m *Manager) closeWindow(f *file, now time.Time) {
	for _, name := range slices.Sorted(maps.Keys(f.opens.windows)) {
		w := f.opens.windows[name]
		if now.Before(w.until) {
			continue
		}
		f.opens.asked = 0
		if w.more == 0 {
			delete(f.opens.windows, name)
			continue
		}
		// Dated with the last opening it holds, not with now: an incident that was closed since is not opened again.
		m.emitAt(w.last, f, "read", "opened", &wire.Actor{User: name, Process: fmt.Sprintf("+%d more", w.more)})
		f.opens.windows[name] = &openWindowState{until: now.Add(openWindow)}
	}
}

// step moves f through the table. An illegal move is a bug: it is logged and
// the state is kept.
func (m *Manager) step(f *file, t trigger, reason string) {
	to, err := transition(f.status, t)
	if err != nil {
		log.Printf("%v (placement %s)", err, f.id)
		return
	}
	f.status = to
	f.reason = ""
	if to == failedToPlace || to == failedToRestore {
		f.reason = reason
	}
}

// write (re)writes f and moves it with ok on success or to a failed state.
// failReason, when set, replaces the reason derived from the error.
//
// A placement (ok == placed) writes only where nothing stands or where the
// agent's own recorded decoy stands, unchanged; anything else is someone
// else's file and is left alone as "name in use". A rewrite or a restore
// writes over whatever stands at a path the agent holds: that is the drift
// being repaired.
func (m *Manager) write(f *file, ok trigger, failReason string) {
	err := error(nil)
	if ok == placed {
		err = m.claim(pathKey(f.path), f.path)
	}
	if err == nil && !m.allowed(f) {
		err = errNotAllowed
	}
	var mode fs.FileMode
	if err == nil {
		mode, err = m.put(f)
	}
	if err != nil {
		if failReason == "" {
			failReason = writeReason(err)
		}
		m.step(f, writeFailed, failReason)
		return
	}
	f.mode = mode
	m.step(f, ok, "")
}

// claim returns nil when path is free or holds the agent's own recorded
// decoy exactly as recorded, and errInUse otherwise. A file with no record,
// or another identity, is not read.
func (m *Manager) claim(key, path string) error {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	rec, ok := m.ledger.get(key)
	if !ok || !m.matches(rec) {
		return errInUse
	}
	return nil
}

// matches reports whether rec's path still holds rec's file, unchanged.
func (m *Manager) matches(rec record) bool {
	return m.standing(rec) == standingIntact
}

// standing is what stands at a recorded decoy's path.
type standing string

const (
	standingIntact  standing = "intact"  // the recorded file, as written
	standingChanged standing = "changed" // the recorded file (same identity), other content
	standingGone    standing = "gone"    // nothing
	// standingOther: another file, something that is not a plain file, or
	// what could not be read. Never written over by a placement.
	standingOther standing = "other"
)

// standing classifies rec's path. The identity is checked on the handle
// before anything is read; a file of another identity is not read.
func (m *Manager) standing(rec record) standing {
	if _, err := os.Lstat(rec.Path); errors.Is(err, fs.ErrNotExist) {
		return standingGone
	} else if err != nil {
		return standingOther
	}
	p, err := m.open(rec.Path)
	if err != nil {
		return standingOther
	}
	defer p.close()
	if p.id != rec.ID {
		return standingOther
	}
	if p.size != rec.Size {
		return standingChanged
	}
	sum, err := p.sum(rec.Size)
	switch {
	case err != nil:
		return standingOther
	case fmt.Sprintf("%x", sum) != rec.Sum:
		return standingChanged
	}
	return standingIntact
}

// unplace deletes a recorded decoy that is no longer planned, if it is still
// the agent's own and unchanged, and forgets it. Someone else's file at the
// path, or a changed one, is left in place.
func (m *Manager) unplace(key string, rec record) {
	_, err := os.Lstat(rec.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		log.Printf("filedecoy: could not check a removed decoy: %v", err)
		return
	case m.matches(rec):
		if err := os.Remove(rec.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Printf("filedecoy: could not remove a decoy: %v", err)
			return
		}
	}
	m.ledger.drop(key)
}

// resolve maps a placement to its absolute path, or a reason it is refused.
// `shared` falls back to the documents folder when no shared folder is set.
func (m *Manager) resolve(p wire.Placement) (string, string) {
	if !fileName.MatchString(p.FileName) || strings.Contains(p.FileName, "..") {
		return "", reasonBadName
	}
	dir, ok := m.dirs[p.FileLocation]
	if ok && dir == "" && p.FileLocation == locationShared {
		dir = m.dirs[locationDocuments]
	}
	if !ok || dir == "" {
		return "", reasonBadLocation
	}
	return filepath.Join(dir, p.FileName), ""
}

// put writes f's content to a temp file in the same folder and renames it
// over the decoy, so the decoy is never seen half written. Whatever stood at
// the path that is not a regular file (a symlink, junction, folder or FIFO)
// is removed first; os.Remove never follows a link. A configured shared
// folder is created when missing. The documents folder is created only where
// createDocuments says so, and only its last level: on Linux /srv/share when
// /srv exists, never a tree on a host that lacks it (WIRE-003).
//
// The temp file's identity is taken from its own handle and recorded before
// the rename, which keeps the identity, so a crash in between never leaves
// an unrecorded decoy. It returns the written file's mode.
func (m *Manager) put(f *file) (fs.FileMode, error) {
	dir := filepath.Dir(f.path)
	if shared := m.dirs[locationShared]; shared != "" && dir == filepath.Clean(shared) {
		if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- a shared folder others must read
			return 0, err
		}
	} else if docs := m.dirs[locationDocuments]; createDocuments && docs != "" && dir == filepath.Clean(docs) {
		if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) { // #nosec G301 -- others must read it
			return 0, err
		}
	}
	if fi, err := os.Lstat(f.path); err == nil && m.notPlain(f.path, fi) {
		if err := os.Remove(f.path); err != nil {
			return 0, err
		}
	} else if err == nil && runtime.GOOS == "windows" && fi.Mode().Perm()&0o200 == 0 {
		// Windows will not rename over a read-only file. Chmod there only
		// clears the read-only attribute, which SetFileAttributes sets on a
		// reparse point itself, never on its target.
		if err := os.Chmod(f.path, 0o666); err != nil { // #nosec G302 -- Windows: clears only the read-only attribute
			return 0, err
		}
	}
	tmp, err := os.CreateTemp(dir, ".df-*.tmp")
	if err != nil {
		return 0, err
	}
	name := tmp.Name()
	_, err = tmp.Write(f.content)
	// On Windows the file keeps the folder's inherited ACL.
	if err == nil && runtime.GOOS != "windows" {
		err = tmp.Chmod(0o644)
	}
	if err == nil {
		err = tmp.Sync()
	}
	var id string
	if err == nil {
		id, err = handleID(tmp)
	}
	var mode fs.FileMode
	if err == nil {
		var fi fs.FileInfo
		if fi, err = tmp.Stat(); err == nil {
			mode = fi.Mode()
		}
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		age(name, dir, f.path, f.sum[:])
	}
	if err == nil && m.prepare != nil {
		m.prepare(name, id)
	}
	key := pathKey(f.path)
	prev, hadPrev := m.ledger.get(key)
	if err == nil {
		if lerr := m.ledger.set(key, record{Path: f.path, ID: id, Size: int64(len(f.content)), Sum: fmt.Sprintf("%x", f.sum)}); lerr != nil {
			log.Printf("filedecoy: could not save the decoy ledger: %v", lerr)
			err = errLedger
		} else if err = m.rename(name, f.path); err != nil {
			m.restoreRecord(key, prev, hadPrev)
		}
	}
	if err != nil {
		os.Remove(name)
		return 0, err
	}
	return mode, nil
}

// restoreRecord puts back the ledger entry from before a failed rename.
func (m *Manager) restoreRecord(key string, prev record, had bool) {
	if !had {
		m.ledger.drop(key)
		return
	}
	if err := m.ledger.set(key, prev); err != nil {
		log.Printf("filedecoy: could not save the decoy ledger: %v", err)
	}
}

// inspect compares the decoy on disk with what was written and names the
// drift: delete, modify, rename, or "" for none. read is false when the file
// could not be read, so nothing is known; Check counts those. It never
// follows a link and never blocks on a FIFO.
func (m *Manager) inspect(f *file) (action string, read bool) {
	fi, err := os.Lstat(f.path)
	if errors.Is(err, fs.ErrNotExist) {
		return "delete", true
	}
	if err != nil {
		return "", false
	}
	if fi.Mode()&special != 0 {
		return "modify", true
	}
	p, err := m.open(f.path)
	if errors.Is(err, errNotRegular) {
		return "modify", true // swapped for a link or folder since the lstat
	}
	if err != nil {
		// As for a Windows file whose deletion waits on a scanner's handle.
		return "", false
	}
	defer p.close()
	if p.size != int64(len(f.content)) || p.mode.Perm() != f.mode.Perm() {
		return "modify", true
	}
	sum, err := p.sum(int64(len(f.content)))
	if err != nil {
		return "", false
	}
	if sum != f.sum {
		return "modify", true
	}
	if rec, ok := m.ledger.get(pathKey(f.path)); !ok || p.id != rec.ID {
		return "rename", true
	}
	return "", true
}

func (m *Manager) emit(f *file, action, outcome string, actor *wire.Actor) {
	m.emitAt(m.clock(), f, action, outcome, actor)
}

func (m *Manager) emitAt(at time.Time, f *file, action, outcome string, actor *wire.Actor) {
	id := f.id
	m.sink(wire.Event{
		Version:   1,
		ID:        newUUID(),
		Revision:  m.revision,
		Observed:  at.UTC(),
		Listener:  f.listener,
		Peer:      peer,
		Placement: &id,
		Action:    action,
		Outcome:   outcome,
		Actor:     actor,
	})
}

// sorted is the files in placement-id order, so passes are deterministic.
func (m *Manager) sorted() []*file {
	out := make([]*file, 0, len(m.files))
	for _, f := range m.files {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

// writeReason is a short, path-free reason for a failed write.
func writeReason(err error) string {
	switch {
	case errors.Is(err, errInUse):
		return reasonInUse
	case errors.Is(err, errNotAllowed):
		return reasonNotAllowed
	case errors.Is(err, errLedger):
		return reasonLedger
	case errors.Is(err, fs.ErrNotExist):
		return reasonMissing
	case errors.Is(err, fs.ErrPermission):
		return reasonNotWritable
	default:
		return reasonWrite
	}
}

// short trims s to the manager's limit for actor strings.
func short(s string) string {
	if r := []rune(s); len(r) > maxActor {
		return string(r[:maxActor])
	}
	return s
}

func newUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// pendingContent is plan content waiting to be written.
type pendingContent struct {
	content []byte
	sum     [sha256.Size]byte
}

// notPlain reports whether what lstat found at path is anything but a plain
// file: decided from the mode bits, or, for an irregular mode (a Windows
// reparse point), on a no-follow handle.
func (m *Manager) notPlain(path string, fi fs.FileInfo) bool {
	if fi.Mode()&special != 0 {
		return true
	}
	if fi.Mode()&fs.ModeIrregular == 0 {
		return false
	}
	p, err := m.open(path)
	if err != nil {
		return errors.Is(err, errNotRegular)
	}
	p.close()
	return false
}

// Documents is the folder of `documents` decoy files on this OS.
func Documents() string { return documentsDir }
