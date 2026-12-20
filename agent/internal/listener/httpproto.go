package listener

import (
	"encoding/base64"
	"fmt"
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
	headers             map[string]string // lower-case name -> first value
	body                []byte            // at most webBodyMax
}

const (
	webBodyMax     = 64 << 10
	webRequestsMax = 8
)

// webReply is a decoy's answer: its status line, content type, body and
// extra headers.
type webReply struct {
	status  int
	ctype   string
	body    string
	headers []string // "Name: value"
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

var statusText = map[int]string{200: "OK", 201: "Created", 204: "No Content", 400: "Bad Request",
	401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 409: "Conflict",
	500: "Internal Server Error", 503: "Service Unavailable"}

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
		r, err := readWebRequest(cv)
		if err != nil {
			return finish()
		}
		if len(w.requests) < webRequestsMax {
			w.requests = append(w.requests, printable([]byte(r.method+" "+r.path), 120))
		}
		if ua := r.headers["user-agent"]; ua != "" && w.ua == "" {
			w.ua = printable([]byte(ua), textMax)
		}
		if w.cred == nil {
			w.cred = webCredential(r.headers["authorization"])
		}
		rep := answer(r, &w)
		head := fmt.Sprintf("HTTP/1.1 %d %s\r\n", rep.status, statusText[rep.status])
		if server != "" {
			head += "Server: " + server + "\r\n"
		}
		head += "Date: " + time.Now().UTC().Format(time.RFC1123) + "\r\n"
		for _, h := range rep.headers {
			head += h + "\r\n"
		}
		if rep.ctype != "" {
			head += "Content-Type: " + rep.ctype + "\r\n"
		}
		head += "Content-Length: " + strconv.Itoa(len(rep.body)) + "\r\n\r\n"
		body := rep.body
		if r.method == "HEAD" {
			body = ""
		}
		if cv.write([]byte(head+body)) != nil || strings.EqualFold(r.headers["connection"], "close") {
			return finish()
		}
	}
	return finish()
}

func readWebRequest(cv *conv) (*webRequest, error) {
	line, err := cv.line(4096)
	if err != nil {
		return nil, err
	}
	if line == "" { // A blank line between pipelined requests.
		if line, err = cv.line(4096); err != nil || line == "" {
			return nil, errLimit
		}
	}
	method, rest, ok := strings.Cut(line, " ")
	target, version, _ := strings.Cut(rest, " ")
	if !ok || !strings.HasPrefix(version, "HTTP/1.") || len(method) > 16 {
		return nil, errLimit
	}
	path, query, _ := strings.Cut(target, "?")
	r := &webRequest{method: strings.ToUpper(method), path: path, query: query, headers: map[string]string{}}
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
	if strings.EqualFold(r.headers["transfer-encoding"], "chunked") {
		r.body, err = readChunked(cv)
		return r, err
	}
	if n, err := strconv.Atoi(r.headers["content-length"]); err == nil && n > 0 {
		if n > protoReadMax {
			return nil, errLimit
		}
		b, err := cv.read(n)
		if err != nil {
			return nil, err
		}
		r.body = b[:min(len(b), webBodyMax)]
	}
	return r, nil
}

func readChunked(cv *conv) ([]byte, error) {
	var out []byte
	for i := 0; i < 256; i++ {
		line, err := cv.line(64)
		if err != nil {
			return out, err
		}
		size, _, _ := strings.Cut(line, ";")
		n, err := strconv.ParseInt(strings.TrimSpace(size), 16, 32)
		if err != nil || n < 0 || len(out)+int(n) > protoReadMax {
			return out, errLimit
		}
		if n == 0 {
			cv.line(64)
			return out[:min(len(out), webBodyMax)], nil
		}
		b, err := cv.read(int(n) + 2)
		if err != nil {
			return out, err
		}
		out = append(out, b[:n]...)
	}
	return out, errLimit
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
