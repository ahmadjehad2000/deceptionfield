package spool

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

func sized(id, n int) wire.Event {
	return wire.Event{Version: 1, ID: fmt.Sprintf("e%d", id), Listener: "web", Observed: time.Now(), Action: strings.Repeat("a", n)}
}

// What a decoy in an intruder's hands says must not keep the agent from
// starting, nor fill the host's disk or memory.
func TestNoEventKeepsTheAgentFromStarting(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, 100)
	if err != nil {
		t.Fatal(err)
	}
	for id, n := range []int{10, 17 << 20, 20} {
		if err := s.Append(sized(id, n)); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	check := func() {
		t.Helper()
		if s, err = Open(dir, 100); err != nil {
			t.Fatalf("the agent can never start again: %v", err)
		}
		if got := s.Report(); got.Backlog != 2 || got.Loss == nil || got.Loss.Count < 1 {
			t.Errorf("%+v", got)
		}
		s.Close()
	}
	check()
	// Nor one that an agent from before 0.2.7 left on the disk.
	f, err := os.OpenFile(filepath.Join(dir, "events.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(f, `{"id":"x","action":"%s"}`+"\n", strings.Repeat("a", 17<<20))
	f.Close()
	check()
}

func TestTheQueueHasASizeToo(t *testing.T) {
	old := bytesMax
	bytesMax = 1 << 20
	defer func() { bytesMax = old }()
	dir := t.TempDir()
	s, err := Open(dir, 20000)
	if err != nil {
		t.Fatal(err)
	}
	for id := range 100 {
		if err := s.Append(sized(id, 50<<10)); err != nil {
			t.Fatal(err)
		}
	}
	info, _ := os.Stat(filepath.Join(dir, "events.jsonl"))
	if r := s.Report(); info.Size() > int64(bytesMax) || r.Backlog != 20 || r.Loss.Count != 80 {
		t.Fatalf("%d bytes, %+v, %+v", info.Size(), r, r.Loss)
	}
	// What is delivered makes room again, also after a restart.
	if err := s.Ack([]string{"e0", "e1"}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err = Open(dir, 20000); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for id := range 3 {
		s.Append(sized(200+id, 50<<10))
	}
	if got := s.Report().Backlog; got != 20 {
		t.Errorf("%d events", got)
	}
}
