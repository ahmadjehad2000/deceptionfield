package filedecoy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The macOS watcher runs Apple's eslogger (macOS 13 and later), an Endpoint
// Security client that writes each open on the system as one JSON line. The
// agent must run as root, and macOS must grant it Full Disk Access (as for
// any Endpoint Security client); without either eslogger exits at once and
// the watcher is unavailable with the reason. eslogger has no path filter,
// so the agent looks for a decoy's path in each line before it decodes one.
// It is watching once eslogger has delivered its first event.

const (
	reasonNoEslogger = "needs macOS 13 or later (eslogger)"
	reasonESAccess   = "needs Full Disk Access for the agent (System Settings, Privacy & Security)"
	reasonESRoot     = "needs root"
	reasonESStopped  = "eslogger stopped"
	reasonESWaiting  = "waiting for eslogger's first event"
	esLineMax        = 1 << 20
)

// esProcess is a running eslogger: its JSON lines, and wait for its end
// (with what it wrote to stderr).
type esProcess struct {
	lines io.ReadCloser
	wait  func() (stderr string, err error)
	stop  func()
}

type esWatcher struct {
	opened func(path string, actor wire.Actor)
	start  func() (*esProcess, error)
	self   int

	mu      sync.Mutex
	st      watchMachine
	proc    *esProcess
	tried   map[string]string
	needles map[string][][]byte // decoy path -> the forms it takes in a line
	readers sync.WaitGroup
}

func newESWatcher(opened func(string, wire.Actor), start func() (*esProcess, error)) *esWatcher {
	return &esWatcher{opened: opened, start: start, self: os.Getpid(), st: watchMachine{status: watchOff}}
}

func (w *esWatcher) Watch(paths map[string]string) wire.WatchState {
	w.mu.Lock()
	defer w.mu.Unlock()
	want := map[string]string{}
	for id, p := range paths {
		want[id] = filepath.Clean(p)
	}
	w.needles = map[string][][]byte{}
	for _, p := range want {
		// eslogger writes / as \/ in JSON strings.
		w.needles[p] = [][]byte{[]byte(`"` + p + `"`), []byte(`"` + strings.ReplaceAll(p, "/", `\/`) + `"`)}
	}
	switch w.st.status {
	case watchOff:
		if len(want) == 0 {
			return w.st.report()
		}
	case watchUnavailable:
		if maps.Equal(want, w.tried) {
			return w.st.report()
		}
	case watchStarting, watchWatching:
		w.tried = want
		return w.st.report()
	}
	w.tried = want
	w.st.step(watchStart, "")
	proc, err := w.start()
	if err != nil {
		w.st.step(watchRefused, esReason(err, ""))
		return w.st.report()
	}
	w.proc = proc
	w.st.reason = reasonESWaiting
	w.readers.Add(1)
	go w.read(proc)
	return w.st.report()
}

func (w *esWatcher) Close() {
	w.mu.Lock()
	proc := w.proc
	w.proc = nil
	w.st.step(watchStop, "")
	w.mu.Unlock()
	if proc != nil {
		proc.stop()
	}
	w.readers.Wait()
}

// read takes eslogger's lines until it ends.
func (w *esWatcher) read(proc *esProcess) {
	defer w.readers.Done()
	sc := bufio.NewScanner(proc.lines)
	sc.Buffer(make([]byte, 64<<10), esLineMax)
	first := true
	for sc.Scan() {
		line := sc.Bytes()
		w.mu.Lock()
		if w.proc != proc {
			w.mu.Unlock()
			continue // Closed: drain until eslogger is gone.
		}
		if first {
			first = false
			w.st.step(watchArmed, "")
		}
		var hit string
		for p, forms := range w.needles {
			for _, n := range forms {
				if bytes.Contains(line, n) {
					hit = p
				}
			}
		}
		w.mu.Unlock()
		if hit != "" {
			w.event(line, hit)
		}
	}
	stderr, err := proc.wait()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.proc == proc {
		w.proc = nil
		w.st.step(watchRefused, esReason(err, stderr))
	}
}

// esEvent is the part of an eslogger open event the watcher reads.
type esEvent struct {
	Process struct {
		AuditToken struct {
			Pid  int `json:"pid"`
			Euid int `json:"euid"`
		} `json:"audit_token"`
		Executable struct {
			Path string `json:"path"`
		} `json:"executable"`
	} `json:"process"`
	Event struct {
		Open *struct {
			File struct {
				Path string `json:"path"`
			} `json:"file"`
		} `json:"open"`
	} `json:"event"`
}

func (w *esWatcher) event(line []byte, path string) {
	var ev esEvent
	if json.Unmarshal(line, &ev) != nil || ev.Event.Open == nil || filepath.Clean(ev.Event.Open.File.Path) != path {
		return
	}
	pid := ev.Process.AuditToken.Pid
	if pid == w.self {
		return // The agent's own drift check.
	}
	w.opened(path, wire.Actor{Pid: pid, Process: filepath.Base(ev.Process.Executable.Path),
		User: strconv.Itoa(ev.Process.AuditToken.Euid)})
}

// esReason is why eslogger did not start or stopped, from its error and
// what it wrote to stderr.
func esReason(err error, stderr string) string {
	low := strings.ToLower(stderr)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return reasonNoEslogger
	case strings.Contains(low, "not_permitted") || strings.Contains(low, "not permitted") ||
		strings.Contains(low, "full disk access"):
		return reasonESAccess
	case strings.Contains(low, "not_privileged") || strings.Contains(low, "root"):
		return reasonESRoot
	}
	if s := strings.TrimSpace(stderr); s != "" {
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[:i]
		}
		if len(s) > 80 {
			s = s[:80]
		}
		return reasonESStopped + ": " + s
	}
	return reasonESStopped
}
