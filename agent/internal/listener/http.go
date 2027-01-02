package listener

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// maxHead bounds the request head, terminator included, as the sensor's
// stream limit does.
const maxHead = 8192

var headEnd = []byte("\r\n\r\n")

const response405 = "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

// serveHTTP answers one request with the sensor's exact bytes. A request whose
// head is oversized, slow, not ASCII or whose request line is not three words
// is dropped without an answer or an event, as in the sensor. A method other
// than GET and HEAD gets a 405; POST, PUT, PATCH and DELETE are recorded as
// refused, with what they carried, when the manager takes that.
func serveHTTP(c net.Conn, h hit) {
	c.SetDeadline(time.Now().Add(h.e.headTimeout))
	head, rest := readHead(c)
	if head == nil {
		return
	}
	line := head[:bytes.Index(head, []byte("\r\n"))]
	for _, b := range line {
		if b >= 0x80 {
			return
		}
	}
	words := strings.FieldsFunc(string(line), pyspace)
	if len(words) != 3 {
		return
	}
	method, target := words[0], words[1]
	payload := readBody(c, head, rest)
	c.SetWriteDeadline(time.Now().Add(writeTimeout))
	if method != "GET" && method != "HEAD" {
		c.Write([]byte(response405))
		if refusedMethods[method] && h.e.detail.Load() {
			h.emit(nil, method, "refused", h.greeted(httpDetail(head, target, payload, false)))
		}
		return
	}
	path, _, _ := strings.Cut(target, "?")
	item := match(h.p, path)
	status, body, outcome := "404 Not Found", "Unavailable\n", "missing"
	ctype, generated := "text/plain; charset=utf-8", false
	var placement *string
	if item != nil {
		placement = &item.ID
		now := time.Now()
		switch {
		case item.Expires != nil && !item.Expires.After(now):
			status, outcome = "410 Gone", "expired"
		case item.ValidFrom != nil && item.ValidFrom.After(now):
			outcome = "inactive"
		default:
			asset, ok := h.p.manifest.Assets[item.Asset]
			if !ok {
				return // the sensor's KeyError: no answer, no event
			}
			status, body, outcome = "200 OK", asset, "served"
			if method == "HEAD" {
				outcome = "headers sent"
			}
		}
	}
	if item == nil && h.inMaze(path) {
		h.serveMaze(c, method, path, h.greeted(httpDetail(head, target, payload, false)))
		return
	}
	if item == nil && method == "GET" {
		var rs replyState
		if page, ok := rs.ask(h.e.replierFor(h.e.research.Load()), "http", "GET "+printable([]byte(target), textMax),
			map[string]string{"server": h.persona().HTTPServer, "host": printable([]byte(headerValues(head)["host"]), 120)}); ok {
			status, body, ctype, generated = "200 OK", page, "text/html; charset=utf-8", true
		}
	}
	d := h.greeted(httpDetail(head, target, payload, item != nil))
	if generated && d != nil && d.HTTP != nil {
		d.HTTP.Generated = true
	}
	// A tarpit records the request at once, then answers its status line and
	// one header a tick, never the end of the headers (tarpit.go).
	if h.p.listener.Tarpit && h.e.takeTarpit() {
		defer h.e.giveTarpit()
		h.emit(placement, method, outcome, d)
		drip(c, "HTTP/1.1 "+status+"\r\nContent-Type: "+ctype+"\r\n", tarpitHeader, h.quit)
		return
	}
	out := "HTTP/1.1 " + status + "\r\nContent-Type: " + ctype + "\r\nContent-Length: " +
		strconv.Itoa(len(body)) + "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
	if method == "GET" {
		out += body
	}
	if _, err := c.Write([]byte(out)); err != nil {
		outcome = "interrupted"
	}
	h.emit(placement, method, outcome, d)
}

// greeted adds to d how the client greeted in TLS, for a manager that takes it.
func (h hit) greeted(d *wire.Detail) *wire.Detail {
	if d != nil && d.HTTP != nil && h.greet != nil && h.e.signs.Load() {
		d.HTTP.TLS = h.greet.wire()
	}
	return d
}

// readHead reads until the blank line ending the head and returns it with
// whatever of the body came in the same reads. It returns nil when the head
// exceeds maxHead or the client errs, closes or misses the deadline.
func readHead(c net.Conn) (head, rest []byte) {
	buf := make([]byte, maxHead)
	n := 0
	for n < maxHead {
		k, err := c.Read(buf[n:])
		from := max(0, n-len(headEnd)+1)
		n += k
		if i := bytes.Index(buf[from:n], headEnd); i >= 0 {
			end := from + i + len(headEnd)
			return buf[:end:end], buf[end:n]
		}
		if err != nil {
			return nil, nil
		}
	}
	return nil, nil
}

// readBody returns the request body: what Content-Length states, at most
// bodyReadMax bytes, as far as it arrives before the connection's deadline.
// rest is what readHead already read of it.
func readBody(c net.Conn, head, rest []byte) []byte {
	stated, _ := contentLength(headerValues(head))
	want := int(min(stated, bodyReadMax))
	if len(rest) >= want {
		return rest[:want]
	}
	body := make([]byte, want)
	n := copy(body, rest)
	for n < want {
		k, err := c.Read(body[n:])
		n += k
		if err != nil {
			break
		}
	}
	return body[:n]
}

// match finds the first placement on this listener for path: exact Path, or,
// with a TokenDigest, Path's directory prefix plus a token hashing to it.
func match(p *plan, path string) *wire.Placement {
	for i := range p.manifest.Placements {
		pl := &p.manifest.Placements[i]
		if pl.Listener != p.listener.ID {
			continue
		}
		if pl.TokenDigest != "" {
			prefix := strings.TrimRight(pl.Path, "/") + "/"
			if !strings.HasPrefix(path, prefix) {
				continue
			}
			sum := sha256.Sum256([]byte(path[len(prefix):]))
			if hex.EncodeToString(sum[:]) != pl.TokenDigest {
				continue
			}
		} else if path != pl.Path {
			continue
		}
		return pl
	}
	return nil
}

// pyspace is the ASCII whitespace Python's str.split() splits on.
func pyspace(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x1f:
		return true
	}
	return false
}
