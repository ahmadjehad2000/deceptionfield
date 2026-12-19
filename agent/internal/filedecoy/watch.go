package filedecoy

import (
	"log"
	"sync"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// Watcher reports opens of decoy files to Manager.Opened. Its state follows
// transitionWatch. NewWatcher, one per OS, returns this build's watcher.
type Watcher interface {
	// Watch arms the watcher on paths (placement id to absolute path),
	// replacing any earlier set, and returns the watcher's state. A set that
	// has not changed since the last call is a no-op.
	Watch(paths map[string]string) wire.WatchState
	// Close stops the watcher; no Opened call follows it.
	Close()
}

const reasonUnsupported = "not supported on this OS"

// watchMachine is a watcher's state. It changes only through step, which
// follows the table; reason is set only while unavailable, or while starting
// after nothing could be marked.
type watchMachine struct {
	status watchStatus
	reason string
}

// step moves the watcher with t. An illegal move is a bug: it is logged and
// the state is kept. Becoming unavailable is logged once per move.
func (s *watchMachine) step(t watchTrigger, reason string) {
	to, err := transitionWatch(s.status, t)
	if err != nil {
		log.Print(err)
		return
	}
	if to == watchUnavailable {
		log.Printf("filedecoy: decoy opens are not watched: %s", reason)
	}
	s.status, s.reason = to, ""
	if to == watchUnavailable || to == watchStarting {
		s.reason = reason
	}
}

func (s *watchMachine) report() wire.WatchState {
	return wire.WatchState{State: string(s.status), Reason: s.reason}
}

// unsupportedWatcher is the watcher of an OS without one: the first Watch
// moves it to unavailable, where it stays.
type unsupportedWatcher struct {
	mu sync.Mutex
	st watchMachine
}

func newUnsupportedWatcher() *unsupportedWatcher {
	return &unsupportedWatcher{st: watchMachine{status: watchOff}}
}

func (w *unsupportedWatcher) Watch(map[string]string) wire.WatchState {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.st.status == watchOff {
		w.st.step(watchStart, "")
		w.st.step(watchRefused, reasonUnsupported)
	}
	return w.st.report()
}

func (w *unsupportedWatcher) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.st.step(watchStop, "")
}

// Watching reports whether s, as a Watcher returned it, is the watching
// state: opens of the decoys in place are being reported.
func Watching(s wire.WatchState) bool {
	return watchStatus(s.State) == watchWatching
}

// Wire is s as a Report carries it. The manager's contract takes a reason
// with unavailable only and refuses the whole report otherwise, so the
// reason a watcher keeps while it waits in starting stays on the host.
func Wire(s wire.WatchState) wire.WatchState {
	if watchStatus(s.State) != watchUnavailable {
		s.Reason = ""
	}
	return s
}
