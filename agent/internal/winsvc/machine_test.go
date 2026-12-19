package winsvc

import "testing"

func TestNextIsExhaustive(t *testing.T) {
	want := map[State]map[Event]State{
		Stopped:      {EventStart: StartPending},
		StartPending: {EventStarted: Running, EventStop: StopPending, EventExited: Stopped},
		Running:      {EventStop: StopPending, EventExited: Stopped},
		StopPending:  {EventExited: Stopped},
	}
	moves := 0
	for _, from := range []State{Stopped, StartPending, Running, StopPending} {
		for _, ev := range []Event{EventStart, EventStarted, EventStop, EventExited} {
			to, err := Next(from, ev)
			if exp, ok := want[from][ev]; ok {
				moves++
				if err != nil || to != exp {
					t.Errorf("%s+%s = %q, %v; want %q", from, ev, to, err, exp)
				}
			} else if err == nil {
				t.Errorf("%s+%s = %q; want an error", from, ev, to)
			} else if to != from {
				t.Errorf("%s+%s refused but moved to %q", from, ev, to)
			}
		}
	}
	if moves != 7 {
		t.Fatalf("%d moves; want 7", moves)
	}
	if _, err := Next("paused", EventStart); err == nil {
		t.Error("unknown state accepted")
	}
}

func TestWin32States(t *testing.T) {
	for s, code := range map[State]uint32{Stopped: 1, StartPending: 2, StopPending: 3, Running: 4} {
		if got := s.Win32(); got != code {
			t.Errorf("%s.Win32() = %d; want %d", s, got, code)
		}
	}
}
