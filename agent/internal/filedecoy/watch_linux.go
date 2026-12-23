//go:build linux && (amd64 || arm64)

package filedecoy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unsafe"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// fanotify ABI values (linux/fanotify.h).
const (
	fanClassNotif     = 0x0
	fanCloexec        = 0x1
	fanNonblock       = 0x2
	fanMarkAdd        = 0x1
	fanMarkRemove     = 0x2
	fanMarkOnlyDir    = 0x8
	fanOpen           = 0x20
	fanQOverflow      = 0x4000
	fanEventOnChild   = 0x08000000
	fanMetaVersion    = 3
	fanMetaLen        = 24 // sizeof(struct fanotify_event_metadata)
	atFDCWD           = -100
	folderMarkMask    = fanOpen | fanEventOnChild
	folderMarkFlags   = fanMarkOnlyDir
	fanEventFDOffset  = 16
	fanEventPidOffset = 20
)

const (
	reasonFanPerm    = "fanotify not permitted (needs root)"
	reasonFanNoSys   = "fanotify not supported by this kernel"
	reasonFanInit    = "fanotify could not start"
	reasonMarkPerm   = "not permitted to watch a decoy folder"
	reasonMarkFS     = "a decoy folder's file system cannot be watched"
	reasonMark       = "could not watch a decoy folder"
	reasonNoFolder   = "no decoy folder could be watched"
	reasonReadFailed = "fanotify events could not be read"
	reasonFanVersion = "fanotify version"
)

// NewWatcher returns the fanotify watcher for m.
func NewWatcher(m *Manager) Watcher { return newFanWatcher(m.OpenedFile) }

// inode is a folder's identity: a folder replaced at the same path must be
// marked again.
type inode struct{ dev, ino uint64 }

// fanWatcher marks each decoy folder for FAN_OPEN of its children in one
// fanotify group. Every open by another process is matched by the opened
// file's identity (device and inode, from the event's fd), so a decoy is
// recognised however it was reached and a rewritten decoy needs no new mark;
// opens of other files in the folder match nothing and are dropped.
type fanWatcher struct {
	opened func(id string, actor func() wire.Actor)
	self   int // the agent's pid: its own drift-check reads are not opens

	readers sync.WaitGroup // the read goroutines not yet returned

	mu  sync.Mutex
	st  watchMachine
	fan *os.File // the fanotify group; nil while off or unavailable
	fd  int      // fan's descriptor; Fd() would make fan blocking
	// tried is the folder set the last Watch armed (while watching or
	// starting: the folders marked) or failed with (while unavailable). An
	// unchanged set is not tried again.
	tried map[string]inode
	// versionRefused is set once the kernel spoke an event version this
	// agent does not know, and never cleared, Close included: that kernel
	// never will speak ours, so the group is not started again for the life
	// of the process, which bounds any fd leaked with it to one buffer.
	versionRefused bool
}

func newFanWatcher(opened func(string, func() wire.Actor)) *fanWatcher {
	return &fanWatcher{opened: opened, self: os.Getpid(), st: watchMachine{status: watchOff}}
}

// Watch marks the folders of the decoys at paths. It starts the group on the
// first call that has paths; after unavailable it tries again only when the
// folders changed. It reports watching only while a folder is marked.
func (w *fanWatcher) Watch(paths map[string]string) wire.WatchState {
	want := folders(paths)
	w.mu.Lock()
	defer w.mu.Unlock()
	switch w.st.status {
	case watchOff:
		if len(want) == 0 {
			return w.st.report()
		}
		if w.versionRefused {
			// Used again after Close: unavailable, with no new group.
			w.st.step(watchStart, "")
			w.st.step(watchRefused, reasonFanVersion)
			return w.st.report()
		}
	case watchStarting, watchWatching, watchUnavailable:
		if maps.Equal(want, w.tried) || w.versionRefused {
			return w.st.report()
		}
	}
	if w.fan == nil {
		w.st.step(watchStart, "")
		if reason := w.start(); reason != "" {
			w.tried = want
			w.st.step(watchRefused, reason)
			return w.st.report()
		}
	}
	if reason := w.arm(want); reason != "" {
		w.fan.Close() // makes the reader goroutine return; it is not waited for here
		w.fan, w.tried = nil, want
		w.st.step(watchRefused, reason)
		return w.st.report()
	}
	if len(w.tried) == 0 {
		w.st.step(watchDisarmed, reasonNoFolder)
		return w.st.report()
	}
	w.st.step(watchArmed, "")
	return w.st.report()
}

// Close stops the group and waits for the reader, so no open is reported
// after it returns.
func (w *fanWatcher) Close() {
	w.mu.Lock()
	if w.fan != nil {
		w.fan.Close()
		w.fan = nil
	}
	w.tried = nil
	w.st.step(watchStop, "")
	w.mu.Unlock()
	w.readers.Wait()
}

// start opens a fanotify group and its reader, or returns why it cannot.
// The group is non-blocking so the reader sits in Go's poller and Close
// unblocks it.
func (w *fanWatcher) start() string {
	fd, _, errno := syscall.Syscall(syscall.SYS_FANOTIFY_INIT,
		fanClassNotif|fanCloexec|fanNonblock, uintptr(syscall.O_RDONLY|syscall.O_LARGEFILE), 0)
	switch {
	case errno == syscall.EPERM:
		return reasonFanPerm
	case errno == syscall.ENOSYS:
		return reasonFanNoSys
	case errno != 0:
		return reasonFanInit
	}
	w.fan, w.fd = os.NewFile(fd, "fanotify"), int(fd)
	w.tried = nil // a new group has no marks
	w.readers.Add(1)
	go w.read(w.fan)
	return ""
}

// arm makes the group's marks match want: it unmarks folders no longer
// wanted and marks new or replaced ones. A folder gone since it was listed
// is left for the next Watch. It returns why a mark was refused, or "".
func (w *fanWatcher) arm(want map[string]inode) string {
	for dir := range w.tried {
		if _, ok := want[dir]; !ok {
			mark(w.fd, fanMarkRemove|folderMarkFlags, dir) // may be gone already
		}
	}
	marked := map[string]inode{}
	for dir, id := range want {
		if old, ok := w.tried[dir]; ok && old == id {
			marked[dir] = id
			continue
		}
		switch err := mark(w.fd, fanMarkAdd|folderMarkFlags, dir); {
		case err == nil:
			marked[dir] = id
		case err == syscall.ENOENT || err == syscall.ENOTDIR:
		case err == syscall.EPERM || err == syscall.EACCES:
			return reasonMarkPerm
		case err == syscall.ENODEV || err == syscall.EXDEV || err == syscall.EOPNOTSUPP:
			return reasonMarkFS
		default:
			return reasonMark
		}
	}
	w.tried = marked
	return ""
}

// mark is fanotify_mark(fd, flags, FAN_OPEN|FAN_EVENT_ON_CHILD, AT_FDCWD,
// dir): opens of the folder's files are reported, whatever their inode.
func mark(fd int, flags uintptr, dir string) error {
	p, err := syscall.BytePtrFromString(dir)
	if err != nil {
		return err
	}
	dirfd := atFDCWD
	_, _, errno := syscall.Syscall6(syscall.SYS_FANOTIFY_MARK, uintptr(fd), flags, folderMarkMask,
		uintptr(dirfd), uintptr(unsafe.Pointer(p)), 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// read passes the group's events on until f is closed. A read that fails
// otherwise, or a record it cannot parse, loses the stream: the watcher
// becomes unavailable and closing the group drops the queued events' fds.
func (w *fanWatcher) read(f *os.File) {
	defer w.readers.Done()
	buf := make([]byte, 256*fanMetaLen)
	for {
		n, err := f.Read(buf)
		if err == nil {
			var evs []fanEvent
			evs, err = parseEvents(buf[:n])
			w.dispatch(evs)
		}
		if err != nil {
			if !errors.Is(err, os.ErrClosed) {
				w.lost(f, err)
			}
			return
		}
	}
}

// lost makes the watcher unavailable after its stream failed, unless the
// group was already replaced or closed. The folder set is kept, so the same
// set is not retried every sync.
func (w *fanWatcher) lost(f *os.File, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fan != f {
		return
	}
	log.Printf("filedecoy: fanotify: %v", err)
	f.Close()
	w.fan = nil
	reason := reasonReadFailed
	if errors.Is(err, errFanVersion) {
		reason, w.versionRefused = reasonFanVersion, true
	}
	w.st.step(watchRefused, reason)
}

// dispatch closes every event's fd and reports the opens by other processes,
// by the identity of the opened file. The agent's own opens (its drift check
// and ownership reads) are dropped by pid before anything about them is read.
func (w *fanWatcher) dispatch(evs []fanEvent) {
	for _, ev := range evs {
		id := ""
		if ev.fd >= 0 {
			var st syscall.Stat_t
			if int(ev.pid) != w.self && ev.mask&fanOpen != 0 &&
				syscall.Fstat(int(ev.fd), &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG {
				id = statID(&st)
			}
			syscall.Close(int(ev.fd))
		}
		if ev.mask&fanQOverflow != 0 {
			log.Print("filedecoy: the fanotify queue overflowed; some opens were not seen")
		}
		if id != "" {
			pid := int(ev.pid)
			w.opened(id, func() wire.Actor { return actorOf(pid) })
		}
	}
}

// fanEvent is the part of struct fanotify_event_metadata the watcher uses.
type fanEvent struct {
	mask uint64
	fd   int32
	pid  int32
}

// errFanVersion means a record has a metadata version this agent does not
// know: its layout, fd included, cannot be trusted.
var errFanVersion = errors.New("fanotify: unknown event metadata version")

// parseEvents reads the events in one read's buffer. At the first malformed
// record it stops with an error. A record of the known version whose lengths
// are wrong is returned as a last event with no mask, so its fd is closed and
// nothing is reported. A record of an unknown version gives errFanVersion and
// nothing of it is used: an fd guessed from an unknown layout could be one
// of the agent's own.
func parseEvents(buf []byte) ([]fanEvent, error) {
	var out []fanEvent
	for len(buf) > 0 {
		if len(buf) < fanMetaLen {
			return out, fmt.Errorf("truncated event (%d bytes)", len(buf))
		}
		size := binary.NativeEndian.Uint32(buf[0:4])
		vers := buf[4]
		metaLen := binary.NativeEndian.Uint16(buf[6:8])
		if vers != fanMetaVersion {
			return out, fmt.Errorf("%w: %d, want %d", errFanVersion, vers, fanMetaVersion)
		}
		fd := int32(binary.NativeEndian.Uint32(buf[fanEventFDOffset : fanEventFDOffset+4]))
		if metaLen < fanMetaLen || size < uint32(metaLen) || uint64(size) > uint64(len(buf)) {
			return append(out, fanEvent{fd: fd}), fmt.Errorf("bad event length %d (metadata %d, %d left)", size, metaLen, len(buf))
		}
		out = append(out, fanEvent{
			mask: binary.NativeEndian.Uint64(buf[8:16]),
			fd:   fd,
			pid:  int32(binary.NativeEndian.Uint32(buf[fanEventPidOffset : fanEventPidOffset+4])),
		})
		buf = buf[size:]
	}
	return out, nil
}

// actorOf is who pid is: its command name and its user, by name. The user is
// the one who signed in, when the kernel knows (loginuid, which sudo and su
// leave alone), with the one it acts as when they differ ("j.doe as root").
// The event is read after the open, so a
// process that has exited gives the pid only, and a pid reused in between
// would name the new process: the pid is the one certain field.
func actorOf(pid int) wire.Actor {
	a := wire.Actor{Pid: pid}
	acts, signedIn := "", ""
	dir := "/proc/" + strconv.Itoa(pid)
	if raw, err := os.ReadFile(dir + "/comm"); err == nil {
		a.Process = strings.TrimSpace(string(raw))
	}
	if raw, err := os.ReadFile(dir + "/status"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
				if f := strings.Fields(rest); len(f) > 1 {
					acts = f[1] // real, effective, saved, fs: the effective uid
				}
				break
			}
		}
	}
	if raw, err := os.ReadFile(dir + "/loginuid"); err == nil {
		signedIn = strings.TrimSpace(string(raw))
	}
	// Named last: a directory can take a moment to answer, and the process may
	// be gone by then.
	if acts == "" {
		return a
	}
	a.User = userName(acts)
	if signedIn != "" && signedIn != noLogin {
		if name := userName(signedIn); name != a.User {
			a.User = name + " as " + a.User
		}
	}
	return a
}

// noLogin is the loginuid of a process nobody signed in for: a service's.
const noLogin = "4294967295"

// userName is the account name of uid, or uid itself when this host has none
// for it (a container's user).
func userName(uid string) string {
	if u, err := user.LookupId(uid); err == nil && u.Username != "" {
		return u.Username
	}
	if name := directory.name(uid, time.Now()); name != "" {
		return name
	}
	return uid
}

// directory names the accounts that are not in /etc/passwd: those of LDAP,
// Active Directory or Google OS Login. This program is built without cgo, so
// os/user reads that file only; getent asks what the host is set up to ask.
var directory = &nameService{ask: getent}

const (
	getentWait   = 2 * time.Second
	nameKept     = time.Hour
	nameless     = time.Minute // An unknown uid, or a directory that is down.
	namesKeptMax = 1024
)

type nameService struct {
	ask  func(uid string) string
	mu   sync.Mutex
	kept map[string]keptName
}

type keptName struct {
	name  string
	until time.Time
}

func (s *nameService) name(uid string, now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k, ok := s.kept[uid]; ok && now.Before(k.until) {
		return k.name
	}
	if s.kept == nil || len(s.kept) >= namesKeptMax {
		s.kept = map[string]keptName{}
	}
	k := keptName{s.ask(uid), now.Add(nameKept)}
	if k.name == "" {
		k.until = now.Add(nameless)
	}
	s.kept[uid] = k
	return k.name
}

// getentPaths are fixed, so no PATH decides what a root service runs.
var getentPaths = []string{"/usr/bin/getent", "/bin/getent"}

func getent(uid string) string {
	if _, err := strconv.ParseUint(uid, 10, 32); err != nil {
		return ""
	}
	for _, path := range getentPaths {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), getentWait)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, "passwd", uid) // #nosec G204 -- a fixed program and a number
		cmd.WaitDelay = getentWait
		out, err := cmd.Output()
		if err != nil {
			return ""
		}
		return passwdName(string(out), uid)
	}
	return ""
}

// passwdName is the name in a passwd line, when the line is about uid.
func passwdName(line, uid string) string {
	line, _, _ = strings.Cut(line, "\n")
	f := strings.Split(line, ":")
	if len(f) < 3 || f[2] != uid || len(f[0]) > 80 {
		return ""
	}
	for _, r := range f[0] {
		if !unicode.IsPrint(r) {
			return ""
		}
	}
	return f[0]
}

// folders is the identity of each decoy's folder. A folder that cannot be
// found is left out.
func folders(paths map[string]string) map[string]inode {
	out := map[string]inode{}
	for _, p := range paths {
		dir := filepath.Dir(p)
		var st syscall.Stat_t
		if syscall.Stat(dir, &st) == nil {
			out[dir] = inode{dev: uint64(st.Dev), ino: st.Ino}
		}
	}
	return out
}
