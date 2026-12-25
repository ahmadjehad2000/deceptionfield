// Package reach tries whether this machine can open a connection to other
// decoys of its client, when the manager asks (docs/monitoring.md, "Check
// reach"). It connects, sends nothing and closes.
//
// The agent sits inside a customer's network, so what it will try is decided
// here and not by whoever asks: TCP only, private addresses only, never this
// machine, at most maxTargets at a time and one check in every period.
// `"reach": false` in agent.json refuses all of it.
package reach

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// Capability says the agent takes a sync answer's `reach`.
const Capability = "reach-check"

const (
	maxTargets = 256
	atOnce     = 8
	patience   = 3 * time.Second
	period     = 9 * time.Minute // The manager asks at most every ten.
)

// Outcomes (deceptionfield/reach.py).
const (
	open        = "open"
	refused     = "refused"     // The machine answered that nothing listens.
	timeout     = "timeout"     // Nothing answered: a firewall drops it.
	unreachable = "unreachable" // No way there.
	blocked     = "blocked"     // This machine's own rules forbid it.
	failed      = "error"
)

// Allowed says whether addr may be tried at all.
func Allowed(addr netip.Addr, own []netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" || !addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
		return false
	}
	for _, mine := range own {
		if mine.Unmap() == addr {
			return false
		}
	}
	return true
}

// Checker runs one check at a time and keeps its result until it was sent.
type Checker struct {
	mu     sync.Mutex
	last   int       // The check that was run or is running.
	at     time.Time // When it began.
	result *wire.ReachReport

	dial func(ctx context.Context, address string) (net.Conn, error)
	own  func() []netip.Addr
	now  func() time.Time
	done sync.WaitGroup
}

func New() *Checker {
	var d net.Dialer
	return &Checker{
		dial: func(ctx context.Context, address string) (net.Conn, error) { return d.DialContext(ctx, "tcp", address) },
		own:  ownAddresses,
		now:  time.Now,
	}
}

// Ask begins the check the manager asks for, in the background, unless it was
// done already or another was less than a period ago.
func (c *Checker) Ask(ctx context.Context, ask *wire.ReachAsk) {
	if c == nil || ask == nil || len(ask.Targets) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if ask.ID == c.last || !c.at.IsZero() && c.now().Sub(c.at) < period {
		return
	}
	c.last, c.at, c.result = ask.ID, c.now(), nil
	targets := ask.Targets
	if len(targets) > maxTargets {
		targets = targets[:maxTargets]
	}
	c.done.Add(1)
	go func() {
		defer c.done.Done()
		found := c.try(ctx, targets)
		if ctx.Err() != nil {
			return
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		c.result = &wire.ReachReport{ID: ask.ID, Results: found}
	}()
}

// Report is what a check found, until Sent; nil when there is nothing to say.
func (c *Checker) Report() *wire.ReachReport {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.result
}

// Sent says the manager has taken report.
func (c *Checker) Sent(report *wire.ReachReport) {
	if c == nil || report == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.result == report {
		c.result = nil
	}
}

// Wait returns once no check runs; its context must have ended.
func (c *Checker) Wait() {
	if c != nil {
		c.done.Wait()
	}
}

func (c *Checker) try(ctx context.Context, targets []wire.ReachTarget) []wire.ReachFound {
	own := c.own()
	found := make([]wire.ReachFound, len(targets))
	slots := make(chan struct{}, atOnce)
	var all sync.WaitGroup
	for i, t := range targets {
		found[i] = wire.ReachFound{N: t.N, Outcome: failed}
		addr, err := netip.ParseAddr(t.Address)
		if err != nil || !Allowed(addr, own) || t.Port < 1 || t.Port > 65535 {
			continue
		}
		all.Add(1)
		slots <- struct{}{}
		go func() {
			defer all.Done()
			defer func() { <-slots }()
			one, cancel := context.WithTimeout(ctx, patience)
			defer cancel()
			conn, err := c.dial(one, net.JoinHostPort(addr.String(), strconv.Itoa(t.Port)))
			if err == nil {
				conn.Close()
			}
			found[i].Outcome = outcome(err)
		}()
	}
	all.Wait()
	return found
}

// isAny says whether err is one of these, which differ by system (errno_*.go).
func isAny(err error, of []error) bool {
	return slices.ContainsFunc(of, func(one error) bool { return errors.Is(err, one) })
}

func outcome(err error) string {
	var slow net.Error
	switch {
	case err == nil:
		return open
	case isAny(err, refusals):
		return refused
	case isAny(err, noRoutes):
		return unreachable
	case isAny(err, forbids):
		return blocked
	case isAny(err, silences), errors.Is(err, context.DeadlineExceeded), errors.As(err, &slow) && slow.Timeout():
		return timeout
	}
	return failed
}

func ownAddresses() []netip.Addr {
	found, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range found {
		if n, ok := a.(*net.IPNet); ok {
			if at, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, at.Unmap())
			}
		}
	}
	return out
}
