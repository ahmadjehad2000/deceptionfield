//go:build linux && (amd64 || arm64)

package filedecoy

import (
	"encoding/binary"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// More of the fanotify ABI (linux/fanotify.h).
const (
	fanClassContent   = 0x4
	fanMarkDontFollow = 0x4
	fanOpenPerm       = 0x10000
	fanAllow          = 0x1
)

const (
	sightingsMax = 512
	sightingKept = 10 * time.Second // A notice follows its opening at once; a process id is used again later.
)

// holder knows who opens a decoy before the opening goes through. A notice
// comes after it, and by then a quick cat has ended and left a number only.
// So the kernel asks here first, and the program waits, for as long as it
// takes to read three small files in /proc, and is always let through.
//
// Only the decoys themselves are held, each by a mark of its own, never their
// folder: other people's files are in there, and nothing of theirs may ever
// wait for this agent. If it ends, the kernel lets everybody through.
//
// Whatever cannot be held (an old kernel, some file systems) is seen by the
// notices of the folder as before.
type holder struct {
	self int

	mu     sync.Mutex
	f      *os.File // the group; nil while off
	fd     int
	marked map[string]bool
	off    bool // this kernel cannot; not tried again
	seen   map[sighting]sighted

	busy    sync.Mutex // held while an answer is worked out; tests take it
	readers sync.WaitGroup
}

type sighting struct {
	pid int
	id  string
}

type sighted struct {
	who process
	at  time.Time
}

// arm makes the held files those at paths. All are marked every time: a mark
// belongs to the file and not to its path, and one written anew can even have
// the number of the one before.
func (h *holder) arm(paths map[string]string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.off {
		return
	}
	want := map[string]bool{}
	for _, p := range paths {
		var st syscall.Stat_t
		if syscall.Lstat(p, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG {
			want[p] = true
		}
	}
	if h.f == nil {
		if len(want) == 0 {
			return
		}
		fd, _, errno := syscall.Syscall(syscall.SYS_FANOTIFY_INIT,
			fanClassContent|fanCloexec|fanNonblock, uintptr(syscall.O_RDONLY|syscall.O_LARGEFILE), 0)
		if errno != 0 {
			h.refused(errno)
			return
		}
		h.fd, h.f, h.marked = int(fd), os.NewFile(fd, "fanotify-hold"), map[string]bool{}
		h.readers.Add(1)
		go h.read(h.f)
	}
	for p := range h.marked {
		if !want[p] {
			fanMark(h.fd, fanMarkRemove|fanMarkDontFollow, fanOpenPerm, p) // Gone with the file, most often.
			delete(h.marked, p)
		}
	}
	for p := range want {
		switch err := fanMark(h.fd, fanMarkAdd|fanMarkDontFollow, fanOpenPerm, p); err {
		case nil:
			h.marked[p] = true
		case syscall.EINVAL: // Built without permission events.
			h.refused(err)
			return
		}
	}
}

// add holds a decoy that is about to be put in its place, so that one written
// again after somebody tampered with it is never open to a program unnamed.
func (h *holder) add(path string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.f != nil {
		fanMark(h.fd, fanMarkAdd|fanMarkDontFollow, fanOpenPerm, path)
	}
}

// refused leaves naming to the notices, for good. The caller holds the lock.
func (h *holder) refused(err error) {
	log.Printf("filedecoy: who opens a decoy can be read only after the opening here (%v): a program that ends at once may stay without a name", err)
	h.off = true
	h.stop()
}

func (h *holder) stop() {
	if h.f != nil {
		h.f.Close() // Lets through whoever waits.
	}
	h.f, h.marked = nil, nil
}

func (h *holder) close() {
	h.mu.Lock()
	h.stop()
	h.mu.Unlock()
	h.readers.Wait()
}

// pause makes the holder stop answering until the function it returns is
// called. For tests.
func (h *holder) pause() func() {
	h.busy.Lock()
	return h.busy.Unlock
}

func (h *holder) read(f *os.File) {
	defer h.readers.Done()
	buf := make([]byte, 64*fanMetaLen)
	for {
		n, err := f.Read(buf)
		if err == nil {
			var evs []fanEvent
			evs, err = parseEvents(buf[:n])
			for _, ev := range evs {
				if ev.fd >= 0 {
					if failed := h.answer(f, ev); failed != nil && err == nil {
						err = failed
					}
				}
			}
		}
		if err != nil {
			h.mu.Lock()
			if h.f == f {
				h.refused(err)
			}
			h.mu.Unlock()
			return
		}
	}
}

// asked is since when somebody waits to open a decoy; 0 when nobody does.
var asked atomic.Int64

// Stuck says that somebody has waited far too long for this agent.
func Stuck() bool {
	at := asked.Load()
	return at != 0 && time.Since(time.Unix(0, at)) > 5*time.Second
}

// answer notes who is opening and lets them. Nothing here may wait for
// anything: a program stands still meanwhile, and it may be this one, reading
// its own decoy. So the user is noted as a number and named later.
func (h *holder) answer(f *os.File, ev fanEvent) error {
	asked.Store(time.Now().UnixNano())
	defer asked.Store(0)
	h.busy.Lock()
	var st syscall.Stat_t
	if int(ev.pid) != h.self && ev.mask&fanOpenPerm != 0 && syscall.Fstat(int(ev.fd), &st) == nil {
		h.note(sighting{int(ev.pid), statID(&st)}, processOf(int(ev.pid)), time.Now())
	}
	h.busy.Unlock()
	var reply [8]byte // struct fanotify_response
	binary.NativeEndian.PutUint32(reply[:4], uint32(ev.fd))
	binary.NativeEndian.PutUint32(reply[4:], fanAllow)
	_, err := f.Write(reply[:])
	syscall.Close(int(ev.fd))
	return err
}

func (h *holder) note(s sighting, who process, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.seen == nil {
		h.seen = map[sighting]sighted{}
	}
	if len(h.seen) >= sightingsMax {
		for k, v := range h.seen {
			if now.Sub(v.at) > sightingKept {
				delete(h.seen, k)
			}
		}
		if len(h.seen) >= sightingsMax {
			clear(h.seen)
		}
	}
	h.seen[s] = sighted{who, now}
}

// actor is who opened the file id as pid, as seen while they waited; ok is
// false when nobody was held.
func (h *holder) actor(pid int, id string) (func() wire.Actor, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.seen[sighting{pid, id}]
	if !ok || time.Since(s.at) > sightingKept {
		return nil, false
	}
	return s.who.actor, true
}
