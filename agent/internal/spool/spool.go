// Package spool is the agent's durable event queue. Events live in an
// append-only JSON-lines file (events.jsonl) that is fsynced on every append
// and compacted on acknowledgement. Loss and gap accounting, which mirrors
// deceptionfield/sensor.py Spool, is persisted in meta.json so it survives
// restarts like the sensor's sqlite metadata table does.
package spool

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

const (
	maxBatch = 100
	maxGaps  = 16
)

// Stats is a snapshot whose fields drop straight into wire.Report.
type Stats struct {
	Backlog int
	Stored  *time.Time
	Ack     *time.Time
	Loss    *wire.Loss
	Gaps    []wire.Loss
}

type meta struct {
	Stored *time.Time  `json:"stored,omitempty"`
	Ack    *time.Time  `json:"ack,omitempty"`
	Loss   *wire.Loss  `json:"loss,omitempty"`
	Gaps   []wire.Loss `json:"gaps,omitempty"`
	Losing bool        `json:"losing"`
}

// eventMax bounds one event as JSON: three times what a manager takes of a hit.
const eventMax = 192 << 10

// bytesMax bounds all of them, which are in memory too: the service may have
// 1 GB (linuxsvc). Tests lower it.
var bytesMax = 128 << 20

type Spool struct {
	mu        sync.Mutex
	dir       string
	capacity  int
	events    []wire.Event
	bytes     int // the size of events.jsonl
	file      *os.File
	meta      meta
	broken    bool                                // events.jsonl may hold a partial line; repair before appending
	writeLine func(f *os.File, line []byte) error // test seam
}

// Open loads (or creates) the spool in dir. A torn final line, as left by a
// crash mid-append, is ignored and the file is rewritten clean.
func Open(dir string, capacity int) (*Spool, error) {
	if capacity < 1 {
		capacity = 1
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Spool{dir: dir, capacity: capacity, writeLine: appendLine}
	if raw, err := os.ReadFile(s.metaPath()); err == nil {
		if json.Unmarshal(raw, &s.meta) != nil {
			s.meta = meta{}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	dirty, err := s.load()
	if err != nil {
		return nil, err
	}
	if n := len(s.events); n > 0 {
		if last := s.events[n-1].Observed; s.meta.Stored == nil || last.After(*s.meta.Stored) {
			s.meta.Stored = &last
		}
	}
	if dirty {
		if err := s.rewrite(s.events); err != nil {
			return nil, err
		}
	}
	if s.file == nil {
		if err := s.reopen(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Spool) eventsPath() string { return filepath.Join(s.dir, "events.jsonl") }
func (s *Spool) metaPath() string   { return filepath.Join(s.dir, "meta.json") }

// load reads events.jsonl and reports whether the file needs rewriting
// (unparseable or unterminated lines).
func (s *Spool) load() (bool, error) {
	raw, err := os.ReadFile(s.eventsPath())
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	dirty := len(raw) > 0 && raw[len(raw)-1] != '\n'
	s.bytes = len(raw)
	for line := range bytes.Lines(raw) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var ev wire.Event
		if len(line) > eventMax || json.Unmarshal(line, &ev) != nil || ev.ID == "" {
			dirty = true
			continue
		}
		s.events = append(s.events, ev)
	}
	return dirty, nil
}

func (s *Spool) reopen() error {
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
	f, err := os.OpenFile(s.eventsPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	s.file = f
	return nil
}

// rewrite atomically replaces events.jsonl with the in-memory events: temp
// file, fsync, rename.
// renameFn is a test seam for the atomic replace.
var renameFn = os.Rename

func appendLine(f *os.File, line []byte) error {
	if _, err := f.Write(line); err != nil {
		return err
	}
	return f.Sync()
}

// rewrite atomically replaces events.jsonl with evs: temp file, fsync, rename.
// The append handle is closed first (Windows cannot rename over an open file)
// and is always reopened, so a failed compaction leaves the spool usable.
func (s *Spool) rewrite(evs []wire.Event) error {
	var buf bytes.Buffer
	for _, ev := range evs {
		line, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
	werr := writeAtomic(s.eventsPath(), buf.Bytes())
	if werr == nil {
		s.bytes = buf.Len()
	}
	if rerr := s.reopen(); werr == nil {
		werr = rerr
	}
	return werr
}

func (s *Spool) saveMeta() error {
	raw, err := json.Marshal(s.meta)
	if err != nil {
		return err
	}
	return writeAtomic(s.metaPath(), raw)
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	// A stale temp file is never reused: it could be a hard link, or on
	// Windows carry another user's ACEs, so it is removed and created afresh.
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return renameFn(tmp, path)
}

// lose counts ev in Loss and in a gap: a new one when newGap, else the current.
func (s *Spool) lose(ev wire.Event, newGap bool) {
	now := time.Now().UTC()
	if s.meta.Loss == nil {
		s.meta.Loss = &wire.Loss{First: now}
	}
	s.meta.Loss.Count++
	s.meta.Loss.Last = now
	if newGap || len(s.meta.Gaps) == 0 {
		s.meta.Gaps = append(s.meta.Gaps, wire.Loss{First: ev.Observed})
	}
	g := &s.meta.Gaps[len(s.meta.Gaps)-1]
	g.Count++
	g.Last = ev.Observed
	if len(s.meta.Gaps) > maxGaps {
		s.meta.Gaps = append([]wire.Loss(nil), s.meta.Gaps[len(s.meta.Gaps)-maxGaps:]...)
	}
}

// Discard removes the events with the given ids without delivering them and
// counts each as lost in its own gap, so the manager sees the loss. Unlike
// Ack it does not touch the ack time. Unknown ids are ignored.
func (s *Spool) Discard(ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	drop := make(map[string]bool, len(ids))
	for _, id := range ids {
		drop[id] = true
	}
	kept := make([]wire.Event, 0, len(s.events))
	var lost []wire.Event
	for _, ev := range s.events {
		if drop[ev.ID] {
			lost = append(lost, ev)
		} else {
			kept = append(kept, ev)
		}
	}
	if len(lost) == 0 {
		return nil
	}
	if err := s.rewrite(kept); err != nil {
		return err
	}
	s.events = kept
	s.broken = false
	for _, ev := range lost {
		s.lose(ev, true)
	}
	s.meta.Losing = false
	return s.saveMeta()
}

// Append stores ev durably. When the spool is full the event is dropped and
// counted in Loss and in the current gap, as sensor.py does. meta.json is
// written only when loss accounting changes; Stored is otherwise derived from
// the last event on open.
func (s *Spool) Append(ev wire.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if len(line) > eventMax { // No decoy says so much, and no manager would take it.
		s.lose(ev, true)
		return s.saveMeta()
	}
	if len(s.events) >= s.capacity || s.bytes+len(line) >= bytesMax {
		s.lose(ev, !s.meta.Losing)
		s.meta.Losing = true
		return s.saveMeta()
	}
	if s.broken || s.file == nil {
		if err := s.rewrite(s.events); err != nil {
			return err
		}
		s.broken = false
	}
	if err := s.writeLine(s.file, append(line, '\n')); err != nil {
		// A partial line may be on disk; repair before the next append.
		s.broken = true
		if s.rewrite(s.events) == nil {
			s.broken = false
		}
		return err
	}
	s.events = append(s.events, ev)
	s.bytes += len(line) + 1
	observed := ev.Observed
	s.meta.Stored = &observed
	if s.meta.Losing {
		s.meta.Losing = false
		return s.saveMeta()
	}
	return nil
}

// Batch returns up to n (at most 100) of the oldest events.
func (s *Spool) Batch(n int) []wire.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > maxBatch {
		n = maxBatch
	}
	if n > len(s.events) {
		n = len(s.events)
	}
	if n <= 0 {
		return nil
	}
	return append([]wire.Event(nil), s.events[:n]...)
}

// Ack removes the events with the given ids. Unknown ids are ignored. The
// ack time is recorded only when something was removed. In-memory state
// changes only after the compaction succeeds.
func (s *Spool) Ack(ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	drop := make(map[string]bool, len(ids))
	for _, id := range ids {
		drop[id] = true
	}
	kept := make([]wire.Event, 0, len(s.events))
	for _, ev := range s.events {
		if !drop[ev.ID] {
			kept = append(kept, ev)
		}
	}
	if len(kept) == len(s.events) {
		return nil
	}
	if err := s.rewrite(kept); err != nil {
		return err
	}
	s.events = kept
	s.broken = false
	now := time.Now().UTC()
	s.meta.Ack = &now
	return s.saveMeta()
}

// Report returns the spool's counters in the shape wire.Report wants.
func (s *Spool) Report() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{Backlog: len(s.events), Stored: s.meta.Stored, Ack: s.meta.Ack}
	if s.meta.Loss != nil {
		l := *s.meta.Loss
		st.Loss = &l
	}
	st.Gaps = append([]wire.Loss(nil), s.meta.Gaps...)
	return st
}

// Close persists the metadata and releases the file handle.
func (s *Spool) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	merr := s.saveMeta()
	err := s.file.Close()
	s.file = nil
	if merr != nil {
		return merr
	}
	return err
}
