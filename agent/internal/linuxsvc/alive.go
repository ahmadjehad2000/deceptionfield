package linuxsvc

import (
	"context"
	"net"
	"os"
	"strconv"
	"time"
)

// Alive gives systemd the sign of life that WatchdogSec asks for, for as long
// as stuck says no. Without them systemd kills the service and starts it
// again. It does nothing where nobody asks for signs of life.
func Alive(ctx context.Context, stuck func() bool) {
	every := watched(os.Getenv)
	if every == 0 {
		return
	}
	c, err := net.Dial("unixgram", os.Getenv("NOTIFY_SOCKET")) // #nosec G704 -- a local socket, which systemd names to its own service
	if err != nil {
		return // Then systemd cannot hear it, and has to start it again.
	}
	go func() {
		defer c.Close()
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			if !stuck() {
				c.Write([]byte("WATCHDOG=1"))
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// watched is how often a sign is due: three times in the time systemd waits.
func watched(env func(string) string) time.Duration {
	us, err := strconv.ParseInt(env("WATCHDOG_USEC"), 10, 64)
	if err != nil || us < 1 || env("NOTIFY_SOCKET") == "" {
		return 0
	}
	if pid := env("WATCHDOG_PID"); pid != "" && pid != strconv.Itoa(os.Getpid()) {
		return 0
	}
	return max(time.Duration(us)*time.Microsecond/3, time.Millisecond)
}
