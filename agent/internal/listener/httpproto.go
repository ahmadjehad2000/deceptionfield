package listener

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The HTTP protocol decoys (Elasticsearch, the Docker Engine API, IPP,
// TR-069, Ollama, OpenAI-compatible servers and ComfyUI) share one reader:
// HTTP/1.x requests on one connection, each answered by the decoy's own
// function, with Basic and bearer sign-ins kept as credentials. The decoy's
// answer may record commands, URLs and an exploit in the session, and facts.

// webRequest is one request as a decoy reads it.
type webRequest struct {
	method, path, query string
	old                 bool              // HTTP/1.0: one answer, then the connection ends
	headers             map[string]string // lower-case name -> first value
	body                []byte            // its first webBodyMax bytes
	size                int               // of the body, as far as it was read
}

const (
	webBodyMax     = 64 << 10
	webSentMax     = 256 << 20 // an image or a print job; the connection's time ends it sooner
	webChunksMax   = 64 << 10
	webRequestsMax = 8
)

// webReply is a decoy's answer: its status line, content type, body and
// extra headers.
type webReply struct {
	status  int
	ctype   string
	body    string
	headers []string // "Name: value"
	parts   []string // instead of body: sent one after the other, pause apart
	pause   time.Duration
}

// webState is what one connection recorded.
type webState struct {
	requests []string
	ua       string
	cred     *wire.Credential
	s        session
	facts    []string
}

func (w *webState) fact(name, value string) {
	for i := 0; i+1 < len(w.facts); i += 2 {
		if w.facts[i] == name {
			return
		}
	}
	w.facts = append(w.facts, name, value)
}

var statusText = map[int]string{200: "OK", 201: "Created", 204: "No Content", 304: "Not Modified", 400: "Bad Request",
	401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 409: "Conflict",
	500: "Internal Server Error", 503: "Service Unavailable"}

// answersInKind are the servers that answer an HTTP/1.0 request as HTTP/1.0;
// the others say 1.1 whatever they are asked.
var answersInKind = map[string]bool{"elasticsearch": true, "docker-api": true, "ollama": true, "ipp": true}

// writtenInGo are the servers made with Go's net/http, whose words for what is
// no request are known to every scanner.
var writtenInGo = map[string]bool{"docker-api": true, "ollama": true}

var errNoRequest = errors.New("that is no HTTP request")

// goRefuses is what net/http says to one it does not take.
func goRefuses(status string) string {
	return "HTTP/1.1 " + status + "\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n" + status
}

// misread answers what is no request, as the server that name stands for does;
// the others hang up.
func misread(cv *conv, name string) {
	switch {
	case writtenInGo[name]:
		cv.writeRaw([]byte(goRefuses("400 Bad Request")))
	case name == "openai-api":
		const said = "Invalid HTTP request received."
		cv.writeRaw([]byte("HTTP/1.1 400 Bad Request\r\ndate: " + time.Now().UTC().Format(http.TimeFormat) + "\r\nserver: uvicorn\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: " +
			strconv.Itoa(len(said)) + "\r\nconnection: close\r\n\r\n" + said))
	}
}

// serveWeb runs an HTTP decoy named name; server is its Server header ("" for
// none).
func serveWeb(cv *conv, name, server string, answer func(r *webRequest, w *webState) webReply) *wire.Detail {
	var w webState
	finish := func() *wire.Detail {
		f := append([]string{"requests", strings.Join(w.requests, " "), "user_agent", w.ua}, w.facts...)
		d := cv.detail(facts(f...), fingerprint(name, uaFamily(w.ua)))
		d.Credential, d.Session = w.cred, w.s.wire()
		return d
	}
	for cv.round() == nil {
		r, err := readWebRequest(cv, writtenInGo[name])
		if r == nil {
			if errors.Is(err, errNoRequest) {
				misread(cv, name)
			}
			return finish()
		}
		if writtenInGo[name] && !r.old && r.headers["host"] == "" {
			cv.writeRaw([]byte(goRefuses("400 Bad Request: missing required Host header")))
			return finish()
		}
		if len(w.requests) < webRequestsMax {
			w.requests = append(w.requests, printable([]byte(r.method+" "+r.path), 120))
		}
		if ua := r.headers["user-agent"]; ua != "" && w.ua == "" {
			w.ua = printable([]byte(ua), textMax)
		}
		if c := webCredential(r.headers["authorization"]); c != nil {
			cv.signIn(&w.cred, c, finish)
		}
		if r.size > len(r.body) {
			w.fact("body_bytes", strconv.Itoa(r.size))
		}
		rep := answer(r, &w)
		if err != nil { // Its body broke off: it was asked all the same.
			return finish()
		}
		version := "HTTP/1.1"
		if r.old && answersInKind[name] {
			version = "HTTP/1.0"
		}
		head := fmt.Sprintf("%s %d %s\r\n", version, rep.status, statusText[rep.status])
		date := time.Now().UTC().Format(http.TimeFormat)
		switch {
		case name == "openai-api": // uvicorn writes all of them small.
			head += "date: " + date + "\r\nserver: " + server + "\r\n"
		case name == "elasticsearch": // It names itself in no header and sends no date.
		case server != "":
			head += "Server: " + server + "\r\nDate: " + date + "\r\n"
		default:
			head += "Date: " + date + "\r\n"
		}
		for _, h := range rep.headers {
			head += h + "\r\n"
		}
		ctype, length := "Content-Type: ", "Content-Length: "
		if name == "elasticsearch" || name == "openai-api" { // As their web servers, Netty and uvicorn, write them.
			ctype, length = "content-type: ", "content-length: "
		}
		if rep.ctype != "" {
			head += ctype + rep.ctype + "\r\n"
		}
		if rep.parts != nil && r.method != "HEAD" {
			if !cv.writeParts(head, rep, r.old) || r.old || strings.EqualFold(r.headers["connection"], "close") {
				return finish()
			}
			continue
		}
		head += length + strconv.Itoa(len(rep.body)) + "\r\n\r\n"
		body := rep.body
		if r.method == "HEAD" {
			body = ""
		}
		if cv.write([]byte(head+body)) != nil || strings.EqualFold(r.headers["connection"], "close") ||
			r.old && !strings.EqualFold(r.headers["connection"], "keep-alive") {
			return finish()
		}
	}
	return finish()
}

// writeParts sends an answer piece by piece, as a server does that writes it
// while it works; false when the client is gone.
func (cv *conv) writeParts(head string, rep webReply, old bool) bool {
	if !old {
		head += "Transfer-Encoding: chunked\r\n"
	}
	if cv.write([]byte(head+"\r\n")) != nil {
		return false
	}
	for i, part := range rep.parts {
		if i > 0 {
			cv.wait(rep.pause)
		}
		if !old {
			part = strconv.FormatInt(int64(len(part)), 16) + "\r\n" + part + "\r\n"
		}
		if cv.write([]byte(part)) != nil {
			return false
		}
	}
	return old || cv.write([]byte("0\r\n\r\n")) == nil
}

// readWebRequest reads one request. A body that breaks off gives both the
// request and the error.
func readWebRequest(cv *conv, strict bool) (*webRequest, error) {
	line, err := cv.line(4096)
	if err != nil {
		return nil, err
	}
	if line == "" && !strict { // A blank line between pipelined requests.
		if line, err = cv.line(4096); err != nil {
			return nil, err
		}
	}
	method, rest, ok := strings.Cut(line, " ")
	target, version, _ := strings.Cut(rest, " ")
	if !ok || !strings.HasPrefix(version, "HTTP/1.") || len(method) > 16 {
		return nil, errNoRequest
	}
	path, query, _ := strings.Cut(target, "?")
	r := &webRequest{old: version == "HTTP/1.0", method: strings.ToUpper(method), path: path, query: query, headers: map[string]string{}}
	for i := 0; ; i++ {
		if i == 64 {
			return nil, errLimit
		}
		h, err := cv.line(8192)
		if err != nil {
			return nil, err
		}
		if h == "" {
			break
		}
		name, value, _ := strings.Cut(h, ":")
		name = strings.ToLower(strings.TrimSpace(name))
		if _, seen := r.headers[name]; !seen {
			r.headers[name] = strings.TrimSpace(value)
		}
	}
	if strings.EqualFold(r.headers["expect"], "100-continue") {
		cv.write([]byte("HTTP/1.1 100 Continue\r\n\r\n"))
	}
	if strings.EqualFold(r.headers["transfer-encoding"], "chunked") {
		return r, r.readChunked(cv)
	}
	if n, err := strconv.Atoi(r.headers["content-length"]); err == nil && n > 0 {
		return r, r.take(cv, n)
	}
	return r, nil
}

// take reads n more bytes of the body: the first webBodyMax are kept, the
// rest is read and dropped, within what one connection may send.
func (r *webRequest) take(cv *conv, n int) error {
	if n > webSentMax-r.size {
		n = webSentMax - r.size
	}
	keep := min(n, webBodyMax-len(r.body))
	b, err := cv.read(keep)
	r.body, r.size = append(r.body, b...), r.size+len(b)
	if err != nil || n == keep {
		return err
	}
	before := cv.in
	err = cv.skip(n - keep)
	if err == nil {
		r.size += n - keep
	} else {
		r.size += cv.in - before
	}
	return err
}

func (r *webRequest) readChunked(cv *conv) error {
	for i := 0; i < webChunksMax && r.size < webSentMax; i++ {
		line, err := cv.line(64)
		if err != nil {
			return err
		}
		size, _, _ := strings.Cut(line, ";")
		n, err := strconv.ParseInt(strings.TrimSpace(size), 16, 32)
		if err != nil || n < 0 {
			return errLimit
		}
		if n == 0 {
			cv.line(64)
			return nil
		}
		if err := r.take(cv, int(n)); err != nil {
			return err
		}
		if _, err := cv.read(2); err != nil {
			return err
		}
	}
	return nil
}

// webCredential is a Basic or bearer sign-in from an Authorization header.
func webCredential(auth string) *wire.Credential {
	scheme, value, ok := strings.Cut(auth, " ")
	if !ok {
		return nil
	}
	switch strings.ToLower(scheme) {
	case "basic":
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
		if err != nil {
			return nil
		}
		user, pass, _ := strings.Cut(string(raw), ":")
		return protoCredential("basic", user, []byte(pass))
	case "bearer":
		return protoCredential("bearer", "", []byte(strings.TrimSpace(value)))
	}
	return nil
}

func jsonReply(status int, body string) webReply {
	return webReply{status: status, ctype: "application/json", body: body}
}
