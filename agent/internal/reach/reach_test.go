package reach

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// Whoever controls the manager must not get a port scanner in every network.
func TestOnlyPrivateAddressesOfOtherMachinesAreTried(t *testing.T) {
	own := []netip.Addr{netip.MustParseAddr("10.0.0.9")}
	for text, want := range map[string]bool{
		"10.0.0.5": true, "172.16.3.4": true, "192.168.1.1": true, "fd00::5": true, "::ffff:10.0.0.5": true,
		"10.0.0.9": false, "::ffff:10.0.0.9": false, "127.0.0.1": false, "::1": false, "169.254.169.254": false,
		"fe80::1%eth0": false, "8.8.8.8": false, "100.64.0.1": false, "2001:db8::1": false, "0.0.0.0": false,
		"224.0.0.1": false, "255.255.255.255": false, "172.32.0.1": false,
	} {
		if got := Allowed(netip.MustParseAddr(text), own); got != want {
			t.Errorf("%s: %v", text, got)
		}
	}
	if Allowed(netip.Addr{}, nil) {
		t.Error("no address at all")
	}
}

func checker(dial func(ctx context.Context, address string) (net.Conn, error)) (*Checker, *time.Time) {
	now := time.Now()
	c := New()
	c.own = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("10.0.0.9")} }
	c.now = func() time.Time { return now }
	c.dial = dial
	return c, &now
}

func asked(id int, targets ...wire.ReachTarget) *wire.ReachAsk {
	return &wire.ReachAsk{ID: id, Targets: targets}
}

func TestEachConnectionSaysHowItWentAndSendsNothing(t *testing.T) {
	sent := make(chan int, 1)
	c, _ := checker(func(ctx context.Context, address string) (net.Conn, error) {
		switch address {
		case "10.0.0.1:445":
			here, there := net.Pipe()
			go func() {
				n, _ := there.Read(make([]byte, 8))
				sent <- n
			}()
			return here, nil
		case "10.0.0.2:22":
			return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
		case "10.0.0.3:22":
			return nil, &net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}
		case "10.0.0.4:22":
			return nil, &net.OpError{Op: "dial", Err: syscall.EPERM}
		case "10.0.0.5:22":
			return nil, context.DeadlineExceeded
		case "10.0.0.6:22":
			return nil, errors.New("odd")
		}
		t.Errorf("tried %s", address)
		return nil, errors.New("never")
	})
	c.Ask(context.Background(), asked(7, wire.ReachTarget{N: 1, Address: "10.0.0.1", Port: 445}, wire.ReachTarget{N: 2, Address: "10.0.0.2", Port: 22},
		wire.ReachTarget{N: 3, Address: "10.0.0.3", Port: 22}, wire.ReachTarget{N: 4, Address: "10.0.0.4", Port: 22},
		wire.ReachTarget{N: 5, Address: "10.0.0.5", Port: 22}, wire.ReachTarget{N: 6, Address: "10.0.0.6", Port: 22},
		wire.ReachTarget{N: 7, Address: "169.254.169.254", Port: 80}, wire.ReachTarget{N: 8, Address: "10.0.0.9", Port: 22},
		wire.ReachTarget{N: 9, Address: "not an address", Port: 22}, wire.ReachTarget{N: 10, Address: "10.0.0.1", Port: 70000}))
	c.Wait()
	got := c.Report()
	want := []string{"open", "refused", "unreachable", "blocked", "timeout", "error", "error", "error", "error", "error"}
	if got == nil || got.ID != 7 || len(got.Results) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i, r := range got.Results {
		if r.N != i+1 || r.Outcome != want[i] {
			t.Errorf("%d: %+v, want %s", i+1, r, want[i])
		}
	}
	if n := <-sent; n != 0 {
		t.Errorf("it sent %d bytes", n)
	}
	c.Sent(got)
	if c.Report() != nil {
		t.Error("reported twice")
	}
}

func TestACheckIsDoneOnceAndNotTooOften(t *testing.T) {
	var tried atomic.Int32
	c, now := checker(func(context.Context, string) (net.Conn, error) { tried.Add(1); return nil, syscall.ECONNREFUSED })
	one := wire.ReachTarget{N: 1, Address: "10.0.0.1", Port: 22}
	many := make([]wire.ReachTarget, maxTargets+50)
	for i := range many {
		many[i] = wire.ReachTarget{N: i + 1, Address: "10.0.0.1", Port: 22}
	}
	for _, step := range []struct {
		ask   *wire.ReachAsk
		after time.Duration
		total int32
	}{{asked(1, one), 0, 1}, {asked(1, one), time.Hour, 1}, {asked(2, one), 0, 2}, {asked(3, one), time.Minute, 2},
		{asked(3, many...), period, 2 + maxTargets}, {nil, time.Hour, 2 + maxTargets}, {asked(4), time.Hour, 2 + maxTargets}} {
		*now = now.Add(step.after)
		c.Ask(context.Background(), step.ask)
		c.Wait()
		if tried.Load() != step.total {
			t.Fatalf("after %+v: %d connections, want %d", step.ask, tried.Load(), step.total)
		}
	}
	var off *Checker // Switched off in agent.json.
	off.Ask(context.Background(), asked(9, one))
	off.Sent(off.Report())
	off.Wait()
}

// The real dialer, against this machine: it is refused, as its own addresses are.
func TestTheRealDialerTellsOpenFromRefused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	c := New()
	conn, err := c.dial(context.Background(), address)
	if outcome(err) != open {
		t.Fatal(err)
	}
	conn.Close()
	l.Close()
	if _, err := c.dial(context.Background(), address); outcome(err) != refused {
		t.Fatalf("a closed port is %q: %v", outcome(err), err)
	}
	if len(c.own()) == 0 {
		t.Fatal("no addresses of its own")
	}
}
