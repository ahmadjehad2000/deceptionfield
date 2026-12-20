package listener

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"time"
)

// A tarpit listener (`tarpit: true`, tcp and http only) holds a connection
// instead of answering it, to cost a scanner time (docs/fingerprinting.md):
//   - tcp: endlessh-style, a random line every tarpitTick before an SSH
//     client would see the version line, which never comes;
//   - http: the request is recorded and answered with its status line, then
//     one header every tarpitTick and never the end of the headers.
//
// The hit is recorded when the connection comes, as any other. At most
// tarpitMax connections are held per engine, each for at most tarpitHold;
// past the cap a connection is answered as usual. A stopped listener lets go
// of its held connections at once.
const tarpitMax = 64

var (
	tarpitTick = 10 * time.Second
	tarpitHold = 30 * time.Minute
)

// takeTarpit claims one of the engine's tarpit slots; false when all are held.
func (e *Engine) takeTarpit() bool {
	for {
		n := e.tarpits.Load()
		if n >= tarpitMax {
			return false
		}
		if e.tarpits.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (e *Engine) giveTarpit() { e.tarpits.Add(-1) }

// drip writes first, then next() every tarpitTick, until the client goes, the
// hold ends or quit closes.
func drip(c net.Conn, first string, next func() string, quit <-chan struct{}) {
	c.SetReadDeadline(time.Time{})
	end := time.NewTimer(tarpitHold)
	defer end.Stop()
	tick := time.NewTicker(tarpitTick)
	defer tick.Stop()
	text := first
	for {
		c.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, err := c.Write([]byte(text)); err != nil {
			return
		}
		select {
		case <-quit:
			return
		case <-end.C:
			return
		case <-tick.C:
		}
		text = next()
	}
}

// tarpitLine is one random line of 3 to 32 printable characters that cannot
// be read as an SSH version line.
func tarpitLine() string {
	var b [33]byte
	rand.Read(b[:])
	n := 3 + int(b[0])%30
	out := make([]byte, 0, n+2)
	for _, v := range b[1 : n+1] {
		out = append(out, 'A'+v%58)
	}
	if out[0] == 'S' {
		out[0] = 's'
	}
	return string(out) + "\r\n"
}

// tarpitHeader is one plausible response header with a random value.
func tarpitHeader() string {
	var b [8]byte
	rand.Read(b[:])
	return "X-Request-Id: " + hex.EncodeToString(b[:]) + "\r\n"
}
