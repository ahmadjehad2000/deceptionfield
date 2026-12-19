package listener

import (
	"io"
	"net"
	"time"
)

// serveTCP records the connection, then writes the banner, if any, and
// records that too. Nothing is read from the client.
func serveTCP(c net.Conn, h hit) {
	h.emit(nil, "connect", "accepted")
	banner := h.p.listener.Banner
	if banner == "" {
		return
	}
	c.SetDeadline(time.Now().Add(writeTimeout))
	if _, err := io.WriteString(c, banner); err != nil {
		return
	}
	h.emit(nil, "banner", "written")
}
