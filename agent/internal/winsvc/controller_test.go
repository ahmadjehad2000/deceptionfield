package winsvc

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// recorder collects the statuses a Controller reports.
type recorder struct {
	mu   sync.Mutex
	seen []Status
	on   func(Status)
}

func (r *recorder) report(s Status) {
	r.mu.Lock()
	r.seen = append(r.seen, s)
	on := r.on
	r.mu.Unlock()
	if on != nil {
		on(s)
	}
}

func (r *recorder) states() []State {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []State
	for _, s := range r.seen {
		out = append(out, s.State)
	}
	return out
}

func (r *recorder) last() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen[len(r.seen)-1]
}

func equalStates(a, b []State) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// serve runs c.Serve in the background; the channel gets its result.
func serve(c *Controller) <-chan bool {
	done := make(chan bool, 1)
	go func() { done <- c.Serve() }()
	return done
}

func waitResult(t *testing.T, done <-chan bool) bool {
	t.Helper()
	select {
	case failed := <-done:
		return failed
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
		return false
	}
}

func TestServeReportsStartPendingThenRunning(t *testing.T) {
	r := &recorder{}
	started := make(chan struct{})
	c := NewController(func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		return nil
	}, r.report)
	done := serve(c)
	<-started
	deadline := time.Now().Add(5 * time.Second)
	for len(r.states()) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := r.states(); !equalStates(got, []State{StartPending, Running}) {
		t.Fatalf("reported %v", got)
	}
	r.mu.Lock()
	first := r.seen[0]
	r.mu.Unlock()
	if first.WaitHint <= 0 {
		t.Errorf("start_pending without a wait hint: %+v", first)
	}
	c.Stop()
	waitResult(t, done)
}

func TestStopCancelsContext(t *testing.T) {
	r := &recorder{}
	cancelled := make(chan struct{})
	running := make(chan struct{})
	c := NewController(func(ctx context.Context) error {
		close(running)
		<-ctx.Done()
		close(cancelled)
		return nil
	}, r.report)
	done := serve(c)
	<-running
	c.Stop()
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("context not cancelled")
	}
	if failed := waitResult(t, done); failed {
		t.Error("a requested stop reported failure")
	}
	if got := r.states(); !equalStates(got, []State{StartPending, Running, StopPending, Stopped}) {
		t.Fatalf("reported %v", got)
	}
	r.mu.Lock()
	hint := r.seen[2].WaitHint
	r.mu.Unlock()
	if hint != 20*time.Second {
		t.Errorf("stop_pending wait hint %v; want 20s", hint)
	}
	if last := r.last(); last.Failed {
		t.Errorf("final status %+v", last)
	}
}

func TestRunErrorIsFailed(t *testing.T) {
	r := &recorder{}
	c := NewController(func(context.Context) error { return errors.New("not enrolled") }, r.report)
	if failed := waitResult(t, serve(c)); !failed {
		t.Error("run error not reported as failure")
	}
	if last := r.last(); last.State != Stopped || !last.Failed {
		t.Errorf("final status %+v", last)
	}
}

func TestRunReturningUnaskedIsFailed(t *testing.T) {
	r := &recorder{}
	c := NewController(func(context.Context) error { return nil }, r.report)
	if failed := waitResult(t, serve(c)); !failed {
		t.Error("an unasked exit not reported as failure")
	}
	if last := r.last(); last.State != Stopped || !last.Failed {
		t.Errorf("final status %+v", last)
	}
}

func TestSecondStopIsIgnored(t *testing.T) {
	r := &recorder{}
	running := make(chan struct{})
	release := make(chan struct{})
	c := NewController(func(ctx context.Context) error {
		close(running)
		<-ctx.Done()
		<-release
		return nil
	}, r.report)
	done := serve(c)
	<-running
	c.Stop()
	c.Stop() // SHUTDOWN after STOP
	close(release)
	if failed := waitResult(t, done); failed {
		t.Error("failed")
	}
	c.Stop() // after Serve returned: harmless
	if got := r.states(); !equalStates(got, []State{StartPending, Running, StopPending, Stopped}) {
		t.Fatalf("reported %v", got)
	}
}

func TestStopDuringStartPending(t *testing.T) {
	r := &recorder{}
	ran := false
	var c *Controller
	r.on = func(s Status) {
		if s.State == StartPending {
			c.Stop()
		}
	}
	c = NewController(func(ctx context.Context) error {
		ran = true
		<-ctx.Done()
		return nil
	}, r.report)
	if failed := waitResult(t, serve(c)); failed {
		t.Error("a requested stop reported failure")
	}
	if got := r.states(); !equalStates(got, []State{StartPending, StopPending, Stopped}) {
		t.Fatalf("reported %v", got)
	}
	if ran {
		t.Error("run started after a stop was asked")
	}
}

func TestRequestedStopWithRunErrorIsNotFailed(t *testing.T) {
	r := &recorder{}
	running := make(chan struct{})
	c := NewController(func(ctx context.Context) error {
		close(running)
		<-ctx.Done()
		return errors.New("spool close failed")
	}, r.report)
	done := serve(c)
	<-running
	c.Stop()
	if failed := waitResult(t, done); failed {
		t.Error("a requested stop reported failure")
	}
	if last := r.last(); last.State != Stopped || last.Failed {
		t.Errorf("final status %+v", last)
	}
}

func TestSlowStopReportsProgress(t *testing.T) {
	r := &recorder{}
	running := make(chan struct{})
	c := NewController(func(ctx context.Context) error {
		close(running)
		<-ctx.Done()
		time.Sleep(100 * time.Millisecond) // ignores the cancellation for a while
		return nil
	}, r.report)
	c.progress = 10 * time.Millisecond
	done := serve(c)
	<-running
	c.Stop()
	if failed := waitResult(t, done); failed {
		t.Error("failed")
	}
	got := r.states()
	pending := 0
	for _, s := range got[2 : len(got)-1] {
		if s != StopPending {
			t.Fatalf("reported %v", got)
		}
		pending++
	}
	if pending < 3 || got[len(got)-1] != Stopped {
		t.Fatalf("reported %v; want repeated stop_pending, then stopped", got)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.seen[2 : len(r.seen)-1] {
		if s.WaitHint != StopWaitHint {
			t.Errorf("progress report %+v", s)
		}
	}
}

func TestDefaultProgressInterval(t *testing.T) {
	c := NewController(func(context.Context) error { return nil }, func(Status) {})
	if c.progress <= 0 || c.progress >= StopWaitHint {
		t.Errorf("progress every %v; want under the %v wait hint", c.progress, StopWaitHint)
	}
}
