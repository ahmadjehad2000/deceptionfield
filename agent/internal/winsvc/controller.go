package winsvc

import (
	"context"
	"log"
	"sync"
	"time"
)

const (
	// StopWaitHint is how long the SCM is told a stop may take.
	StopWaitHint = 20 * time.Second
	// startWaitHint covers start_pending, which lasts until run is launched.
	startWaitHint = 10 * time.Second
)

// Status is one report to the SCM. Failed marks a stop the service did not
// ask for, so the SCM applies the recovery actions.
type Status struct {
	State    State
	WaitHint time.Duration
	Failed   bool
}

// Controller drives run through the service states. All moves happen on the
// goroutine that calls Serve, so reports reach the SCM in order.
type Controller struct {
	run    func(context.Context) error
	report func(Status)

	once     sync.Once
	stopc    chan struct{} // closed by the first Stop
	state    State
	progress time.Duration // stop_pending is re-reported this often
}

// NewController returns a stopped controller for run; report receives every
// status, starting with start_pending.
func NewController(run func(context.Context) error, report func(Status)) *Controller {
	return &Controller{run: run, report: report, stopc: make(chan struct{}), state: Stopped, progress: StopWaitHint / 4}
}

// Stop asks the service to stop (STOP or SHUTDOWN). Only the first call
// counts; it is safe from any goroutine, before, during or after Serve.
func (c *Controller) Stop() {
	c.once.Do(func() { close(c.stopc) })
}

// move applies ev and reports the new state.
func (c *Controller) move(ev Event, s Status) {
	to, err := Next(c.state, ev)
	if err != nil {
		log.Print(err) // unreachable: Serve only makes moves from the table
		return
	}
	c.state = to
	s.State = to
	c.report(s)
}

// Serve runs the service until run returns, and reports whether it failed:
// run returned without a stop being asked. After a requested stop it is not a
// failure, even when run returns an error (which is logged): the SCM must not
// restart a service it was asked to stop.
//
// While stop_pending, the status is re-reported every c.progress with the
// same wait hint, so the SCM sees the checkpoint advance while run finishes.
// That is progress within one state, not a move.
func (c *Controller) Serve() (failed bool) {
	c.move(EventStart, Status{WaitHint: startWaitHint})
	select {
	case <-c.stopc:
		// Asked to stop before run started: it never does.
		c.move(EventStop, Status{WaitHint: StopWaitHint})
		c.move(EventExited, Status{})
		return false
	default:
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.run(ctx) }()
	c.move(EventStarted, Status{})

	stopc := c.stopc
	var tick <-chan time.Time
	asked := false
	for {
		select {
		case <-stopc:
			stopc = nil // a second Stop is ignored
			asked = true
			c.move(EventStop, Status{WaitHint: StopWaitHint})
			cancel()
			ticker := time.NewTicker(c.progress)
			defer ticker.Stop()
			tick = ticker.C
		case <-tick:
			c.report(Status{State: c.state, WaitHint: StopWaitHint})
		case err := <-done:
			failed = !asked
			if err != nil {
				log.Printf("deceptionfield-agent: %v", err)
			}
			if failed {
				log.Print("deceptionfield-agent: exited without being asked to stop")
			}
			c.move(EventExited, Status{Failed: failed})
			return failed
		}
	}
}
