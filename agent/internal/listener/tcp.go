package listener

import (
	"io"
	"net"
	"time"
)

// serveTCP writes the banner, if any, reads what the client sends first and
// records the connection with it, then the banner. Both events carry the time
// they happened, so the connection still comes first.
func serveTCP(c net.Conn, h hit) {
	start := time.Now()
	var written time.Time
	sent := 0
	if banner := h.p.listener.Banner; banner != "" {
		c.SetWriteDeadline(start.Add(writeTimeout))
		if n, err := io.WriteString(c, banner); err == nil {
			sent, written = n, time.Now()
		}
	}
	data := firstBytes(c, h.e.streamTime)
	truncated := len(data) > streamReadMax
	if truncated {
		data = data[:streamReadMax]
	}
	h.emitAt(start, nil, "connect", "accepted", streamDetail(data, sent, time.Since(start), truncated))
	if !written.IsZero() {
		h.emitAt(written, nil, "banner", "written", nil)
	}
}

// tarpitTCP holds a tcp tarpit's connection (tarpit.go): its first line goes
// out at once, the connection is recorded with what the client sent first,
// then a line every tick. False, with nothing written, when the engine holds
// all it may.
func tarpitTCP(c net.Conn, h hit) bool {
	if !h.e.takeTarpit() {
		return false
	}
	defer h.e.giveTarpit()
	start := time.Now()
	first := tarpitLine()
	c.SetWriteDeadline(start.Add(writeTimeout))
	if _, err := io.WriteString(c, first); err != nil {
		return true
	}
	data := firstBytes(c, h.e.streamTime)
	truncated := len(data) > streamReadMax
	if truncated {
		data = data[:streamReadMax]
	}
	d := streamDetail(data, len(first), time.Since(start), truncated)
	d.Stream.Facts = map[string]string{"tarpit": "held"}
	h.emitAt(start, nil, "connect", "accepted", d)
	drip(c, tarpitLine(), tarpitLine, h.quit)
	return true
}

// firstBytes reads what a client sends first: up to one byte more than
// streamReadMax, so that more is known to have come, until it closes or wait
// has passed.
func firstBytes(c net.Conn, wait time.Duration) []byte {
	c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, streamReadMax+1)
	n := 0
	for n < len(buf) {
		k, err := c.Read(buf[n:])
		n += k
		if err != nil {
			break
		}
	}
	return buf[:n]
}
