package spool

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

func ev(i int) wire.Event {
	return wire.Event{Version: 1, ID: fmt.Sprintf("e%d", i), Observed: time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC),
		Listener: "l", Peer: "p", Action: "connect", Outcome: "accepted"}
}

func open(t *testing.T, dir string, capacity int) *Spool {
	t.Helper()
	s, err := Open(dir, capacity)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestAppendBatchAckRoundTrip(t *testing.T) {
	s := open(t, t.TempDir(), 10)
	for i := 0; i < 3; i++ {
		if err := s.Append(ev(i)); err != nil {
			t.Fatal(err)
		}
	}
	b := s.Batch(2)
	if len(b) != 2 || b[0].ID != "e0" || b[1].ID != "e1" {
		t.Fatalf("batch = %+v", b)
	}
	if err := s.Ack([]string{"e0", "e1"}); err != nil {
		t.Fatal(err)
	}
	st := s.Report()
	if st.Backlog != 1 || st.Ack == nil || st.Stored == nil || !st.Stored.Equal(ev(2).Observed) {
		t.Fatalf("stats = %+v", st)
	}
	if b := s.Batch(100); len(b) != 1 || b[0].ID != "e2" {
		t.Fatalf("batch = %+v", b)
	}
}

func TestBatchCappedAt100(t *testing.T) {
	s := open(t, t.TempDir(), 500)
	for i := 0; i < 150; i++ {
		e := ev(0)
		e.ID = fmt.Sprint(i)
		s.Append(e)
	}
	if n := len(s.Batch(1000)); n != 100 {
		t.Fatalf("batch len = %d", n)
	}
}

func TestSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, 2)
	for i := 0; i < 3; i++ {
		s.Append(ev(i))
	}
	s.Ack([]string{"e0"})
	s.Close()
	s2 := open(t, dir, 2)
	st := s2.Report()
	if st.Backlog != 1 || st.Loss == nil || st.Loss.Count != 1 || len(st.Gaps) != 1 || st.Ack == nil || st.Stored == nil {
		t.Fatalf("stats = %+v", st)
	}
	if b := s2.Batch(10); len(b) != 1 || b[0].ID != "e1" {
		t.Fatalf("batch = %+v", b)
	}
}

func TestTornLastLineIgnored(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, 10)
	s.Append(ev(0))
	s.Append(ev(1))
	s.Close()
	f, err := os.OpenFile(filepath.Join(dir, "events.jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"version":1,"id":"torn","obs`)
	f.Close()
	s2 := open(t, dir, 10)
	if b := s2.Batch(10); len(b) != 2 {
		t.Fatalf("batch = %+v", b)
	}
	if err := s2.Append(ev(2)); err != nil {
		t.Fatal(err)
	}
	s2.Close()
	s3 := open(t, dir, 10)
	if b := s3.Batch(10); len(b) != 3 || b[2].ID != "e2" {
		t.Fatalf("after append batch = %+v", b)
	}
}

func TestCapacityDropsAndReportsGap(t *testing.T) {
	s := open(t, t.TempDir(), 3)
	for i := 0; i < 5; i++ {
		s.Append(ev(i))
	}
	st := s.Report()
	if st.Backlog != 3 || st.Loss == nil || st.Loss.Count != 2 || len(st.Gaps) != 1 {
		t.Fatalf("stats = %+v", st)
	}
	g := st.Gaps[0]
	if g.Count != 2 || !g.First.Equal(ev(3).Observed) || !g.Last.Equal(ev(4).Observed) {
		t.Fatalf("gap = %+v", g)
	}
}

func TestGapsClosedOnRecoveryAndCapped(t *testing.T) {
	s := open(t, t.TempDir(), 1)
	s.Append(ev(0))
	for i := 0; i < 20; i++ {
		s.Append(ev(1)) // dropped, opens/extends a gap
		s.Ack([]string{fmt.Sprintf("e%d", 0)})
		e := ev(0)
		e.ID = fmt.Sprintf("e%d", 0)
		s.Append(e) // stored: closes the gap
	}
	st := s.Report()
	if len(st.Gaps) != 16 || st.Loss.Count != 20 {
		t.Fatalf("gaps=%d loss=%+v", len(st.Gaps), st.Loss)
	}
}

func TestAckUnknownIDsIgnored(t *testing.T) {
	s := open(t, t.TempDir(), 5)
	s.Append(ev(0))
	if err := s.Ack([]string{"nope"}); err != nil {
		t.Fatal(err)
	}
	st := s.Report()
	if st.Backlog != 1 || st.Ack != nil {
		t.Fatalf("stats = %+v", st)
	}
}

func TestFailedWriteDoesNotCorruptNextEvent(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, 10)
	s.Append(ev(0))
	fail := true
	s.writeLine = func(f *os.File, line []byte) error {
		if fail {
			fail = false
			f.Write(line[:len(line)/2]) // partial write, then error
			return fmt.Errorf("disk full")
		}
		return appendLine(f, line)
	}
	if err := s.Append(ev(1)); err == nil {
		t.Fatal("expected write error")
	}
	if err := s.Append(ev(2)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2 := open(t, dir, 10)
	b := s2.Batch(10)
	if len(b) != 2 || b[0].ID != "e0" || b[1].ID != "e2" {
		t.Fatalf("batch = %+v", b)
	}
}

func TestAppendWorksAfterFailedCompaction(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, 10)
	s.Append(ev(0))
	s.Append(ev(1))
	old := renameFn
	defer func() { renameFn = old }()
	renameFn = func(from, to string) error {
		if filepath.Base(to) == "events.jsonl" {
			return fmt.Errorf("blocked")
		}
		return old(from, to)
	}
	if err := s.Ack([]string{"e0"}); err == nil {
		t.Fatal("expected compaction error")
	}
	if st := s.Report(); st.Backlog != 2 || st.Ack != nil {
		t.Fatalf("state changed despite failure: %+v", st)
	}
	renameFn = old
	if err := s.Append(ev(2)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2 := open(t, dir, 10)
	if b := s2.Batch(10); len(b) != 3 || b[2].ID != "e2" {
		t.Fatalf("batch = %+v", b)
	}
}

func TestStoredDerivedAfterCrashWithoutClose(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, 10)
	s.Append(ev(0))
	s.Append(ev(5))
	s.file.Close() // simulate crash: no Close, meta.json never written
	s.file = nil
	s2 := open(t, dir, 10)
	if st := s2.Report(); st.Stored == nil || !st.Stored.Equal(ev(5).Observed) {
		t.Fatalf("stats = %+v", st)
	}
}

func TestDiscardCountsLossWithoutAck(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, 10)
	for i := 0; i < 3; i++ {
		if err := s.Append(ev(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Discard([]string{"e1", "unknown"}); err != nil {
		t.Fatal(err)
	}
	st := s.Report()
	if st.Backlog != 2 || st.Ack != nil || st.Loss == nil || st.Loss.Count != 1 {
		t.Fatalf("stats = %+v", st)
	}
	if len(st.Gaps) != 1 || st.Gaps[0].Count != 1 || !st.Gaps[0].First.Equal(ev(1).Observed) {
		t.Fatalf("gaps = %+v", st.Gaps)
	}
	if b := s.Batch(10); len(b) != 2 || b[0].ID != "e0" || b[1].ID != "e2" {
		t.Fatalf("batch = %+v", b)
	}
	s.Close()
	r := open(t, dir, 10)
	if st := r.Report(); st.Backlog != 2 || st.Loss == nil || st.Loss.Count != 1 || len(st.Gaps) != 1 {
		t.Fatalf("after restart = %+v", st)
	}
}

// A stale meta.json.tmp hard-linked to a file outside the spool must not be
// written through.
func TestStaleTmpIsNotWrittenThrough(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, filepath.Join(dir, "meta.json.tmp")); err != nil {
		s.Close()
		t.Skipf("hard link: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(outside); string(got) != "untouched" {
		t.Fatalf("meta.json was written through the stale temp file: outside holds %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "meta.json")); err != nil {
		t.Fatal(err)
	}
}
