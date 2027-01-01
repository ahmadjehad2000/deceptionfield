//go:build !windows

package linuxsvc

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTheSignOfLifeEndsWhenTheAgentIsStuck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "n")
	s, err := net.ListenPacket("unixgram", path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	t.Setenv("NOTIFY_SOCKET", path)
	t.Setenv("WATCHDOG_USEC", "60000")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stuck atomic.Bool
	Alive(ctx, stuck.Load)
	hears := func(within time.Duration) bool {
		b := make([]byte, 99)
		s.SetReadDeadline(time.Now().Add(within))
		n, _, err := s.ReadFrom(b)
		return err == nil && string(b[:n]) == "WATCHDOG=1"
	}
	for range 3 {
		if !hears(5 * time.Second) {
			t.Fatal("no sign of life")
		}
	}
	stuck.Store(true)
	for hears(200 * time.Millisecond) { // What was on its way.
	}
	if hears(200 * time.Millisecond) {
		t.Error("a stuck agent says that it lives")
	}
}

func TestNobodyAsksForSignsOfLife(t *testing.T) {
	for _, env := range []map[string]string{{}, {"WATCHDOG_USEC": "30000000"}, {"NOTIFY_SOCKET": "/x"},
		{"NOTIFY_SOCKET": "/x", "WATCHDOG_USEC": "30000000", "WATCHDOG_PID": "1"}, {"NOTIFY_SOCKET": "/x", "WATCHDOG_USEC": "soon"}} {
		if d := watched(func(k string) string { return env[k] }); d != 0 {
			t.Errorf("%v: %v", env, d)
		}
	}
	if d := watched(func(k string) string { return map[string]string{"NOTIFY_SOCKET": "/x", "WATCHDOG_USEC": "30000000"}[k] }); d != 10*time.Second {
		t.Error(d)
	}
	if u := Unit(Options{Name: "a", Exe: "/opt/a/a", Dir: "/etc/a", Limited: true}); !strings.Contains(u, "WatchdogSec=30\nWatchdogSignal=SIGKILL\nNotifyAccess=main\n") {
		t.Error(u)
	}
}
