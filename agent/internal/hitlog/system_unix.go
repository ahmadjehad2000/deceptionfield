//go:build !windows

package hitlog

import (
	"fmt"
	"io"
	"net"
	"time"
)

var systemSockets = []string{"/dev/log", "/run/systemd/journal/dev-log", "/var/run/syslog", "/var/run/log"}

func openSystem(string) (io.WriteCloser, error) {
	for _, path := range systemSockets {
		for _, kind := range []string{"unixgram", "unix"} {
			if c, err := net.DialTimeout(kind, path, patience); err == nil {
				return c, nil
			}
		}
	}
	return nil, errNoSystemLog
}

// systemHead is what syslog(3) writes: without the host's name.
func systemHead(priority int, at time.Time, tag string) string {
	return fmt.Sprintf("<%d>%s %s", priority, at.Local().Format(time.Stamp), tag)
}
