package listener

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// What a decoy keeps of a request or a connection: an event's detail. This is
// deceptionfield/capture.py in Go; the limits, the redaction patterns and the
// field names must stay equal in both, and the manager enforces the same
// limits again (deceptionfield/contracts.py Detail).
//
// Everything a client sends is hostile and may be someone's real secret. Text
// is reduced to printable ASCII and cut. A password is sent as its length, 8
// hex digits of its SHA-256 (which the manager stores under a key of its own)
// and its shape; its cleartext only for research capture and a protocol that
// carries it in clear (creds.go finish), and the manager encrypts it. An excerpt is redacted before it is cut, and when anything
// was redacted the digest and the hex are left out.
const (
	detailVersion  = 1
	bodyReadMax    = 4096 // bytes of a request body an HTTP decoy reads
	streamReadMax  = 1024 // bytes a TCP decoy reads from a client
	streamReadTime = 3 * time.Second
	excerptMax     = 256
	hexBytes       = 64
	textMax        = 256 // a path or a header value
	queryNames     = 16
	queryNameMax   = 64
	usernameMax    = 120
	passwordMax    = 8192
)

var (
	keptHeaders    = []string{"user-agent", "referer", "accept-language", "x-forwarded-for", "via", "content-type", "host"}
	refusedMethods = map[string]bool{"POST": true, "PUT": true, "PATCH": true, "DELETE": true}
	userFields     = []string{"username", "user", "email", "login"}
	passwordFields = []string{"password", "pass", "passwd", "pwd"}

	// A value: a quoted string (an escaped quote does not end it), one already
	// redacted, a quote that never closes (everything after it), or
	// everything up to the next "&" or white space.
	fieldSecret = regexp.MustCompile(`(?i)((?:pass(?:word|wd|phrase|code)?|pwd?|pin|secret|token|api[_-]?key|access[_-]?key|credentials?)[\w-]*["']?\s*[=:]\s*)` +
		`("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\[redacted\]|["'][\s\S]*|[^&\s]*)`)
	// A line that hands over a secret: FTP and POP3 PASS, SMTP and Redis
	// AUTH, IMAP "tag LOGIN user password".
	lineSecret   = regexp.MustCompile(`(?im)^(\s*(?:\S+\s+)?(?:pass|auth(?:enticate)?|login)\s+)[^\r\n]+`)
	headerSecret = regexp.MustCompile(`(?im)^(\s*(?:(?:proxy-)?authorization|cookie)\s*:\s*)[^\r\n]+`)
	// A multipart form's field named like a secret: the first line of its value.
	partSecret = regexp.MustCompile(`(?i)(name="[^"\r\n]*(?:pass|pwd|pin|secret|token|key)[^"\r\n]*"[^\r\n]*(?:\r?\n[^\r\n]+)*\r?\n\r?\n)[^\r\n]*`)
)

// printable returns data as printable ASCII of at most limit characters;
// every other byte is a dot.
func printable(data []byte, limit int) string {
	if len(data) > limit {
		data = data[:limit]
	}
	out := make([]byte, len(data))
	for i, b := range data {
		if b < 0x20 || b > 0x7e {
			b = '.'
		}
		out[i] = b
	}
	return string(out)
}

// redact replaces secrets in data and reports whether it replaced any.
func redact(data []byte) ([]byte, bool) {
	out := data
	for _, re := range []*regexp.Regexp{headerSecret, lineSecret, partSecret, fieldSecret} {
		out = re.ReplaceAll(out, []byte("${1}[redacted]"))
	}
	return out, !bytes.Equal(out, data)
}

func credential(method string, user, secret *string) *wire.Credential {
	if user == nil && secret == nil {
		return nil
	}
	c := &wire.Credential{Method: method}
	if user != nil {
		c.Username = printable([]byte(*user), usernameMax)
	}
	if secret != nil {
		withSecret(c, []byte(*secret))
	}
	return c
}

// basicCredential reads an "Authorization: Basic" value; nil when it is not one.
func basicCredential(value string) *wire.Credential {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(value), " ")
	if !strings.EqualFold(scheme, "basic") {
		return nil
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(rest))
	if err != nil {
		return nil
	}
	user, secret, found := strings.Cut(string(raw), ":")
	if !found {
		return credential("basic", &user, nil)
	}
	return credential("basic", &user, &secret)
}

func first(get func(string) *string, names []string) *string {
	for _, name := range names {
		if v := get(name); v != nil {
			return v
		}
	}
	return nil
}

// postedCredential reads a posted sign-in form or JSON object by its field
// names; nil when it carries none. A body that starts with "{" is read as
// JSON whatever its content type says.
func postedCredential(contentType string, body []byte) *wire.Credential {
	kind, _, _ := strings.Cut(contentType, ";")
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "application/json" || bytes.HasPrefix(bytes.TrimLeft(body, " \t\r\n\v\f"), []byte("{")) {
		var object map[string]json.RawMessage
		if json.Unmarshal(body, &object) != nil {
			return nil
		}
		lower := make(map[string]json.RawMessage, len(object))
		for key, value := range object {
			lower[strings.ToLower(key)] = value
		}
		get := func(name string) *string {
			var text string
			if raw, ok := lower[name]; !ok || len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &text) != nil {
				return nil
			}
			return &text
		}
		return credential("json", first(get, userFields), first(get, passwordFields))
	}
	if kind != "application/x-www-form-urlencoded" && kind != "" {
		return nil
	}
	lower := map[string]string{}
	for _, pair := range strings.Split(string(body), "&") {
		name, value, _ := strings.Cut(pair, "=")
		name, err1 := url.QueryUnescape(name)
		value, err2 := url.QueryUnescape(value)
		if err1 != nil || err2 != nil {
			continue
		}
		if _, seen := lower[strings.ToLower(name)]; !seen {
			lower[strings.ToLower(name)] = value
		}
	}
	get := func(name string) *string {
		if v, ok := lower[name]; ok {
			return &v
		}
		return nil
	}
	return credential("form", first(get, userFields), first(get, passwordFields))
}

// refererOf keeps scheme, host and path only: a query, a fragment and any
// user:password are dropped.
func refererOf(value string) string {
	for _, mark := range []string{"?", "#"} {
		value, _, _ = strings.Cut(value, mark)
	}
	scheme, rest, found := strings.Cut(value, "://")
	if !found {
		return value
	}
	authority, path, slash := strings.Cut(rest, "/")
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		authority = authority[i+1:]
	}
	if slash {
		path = "/" + path
	}
	return scheme + "://" + authority + path
}

// headerValues returns the head's header fields by lower-case name; the first
// of a repeated name wins.
func headerValues(head []byte) map[string]string {
	out := map[string]string{}
	lines := bytes.Split(head, []byte("\r\n"))
	for _, line := range lines[1:] {
		name, value, found := bytes.Cut(line, []byte(":"))
		if !found {
			continue
		}
		key := strings.ToLower(string(bytes.TrimSpace(name)))
		if _, seen := out[key]; !seen {
			out[key] = string(bytes.TrimSpace(value))
		}
	}
	return out
}

// httpDetail is the detail of one HTTP request. A placement's path is not
// kept: the placement names it, and a tokenised one ends in the bait token,
// which the manager holds only a digest of.
func httpDetail(head []byte, target string, body []byte, matched bool) *wire.Detail {
	headers := headerValues(head)
	path, query, _ := strings.Cut(target, "?")
	h := &wire.HTTPDetail{}
	if !matched {
		p := printable([]byte(path), textMax)
		h.Path = &p
	}
	for _, part := range strings.Split(query, "&") {
		raw, _, _ := strings.Cut(part, "=")
		name, err := url.QueryUnescape(raw)
		if err != nil {
			name = raw
		}
		name = printable([]byte(name), queryNameMax)
		if name == "" || len(h.QueryNames) == queryNames || contains(h.QueryNames, name) {
			continue
		}
		h.QueryNames = append(h.QueryNames, name)
	}
	for _, name := range keptHeaders {
		value := headers[name]
		if value == "" {
			continue
		}
		if name == "referer" {
			value = refererOf(value)
		}
		if h.Headers == nil {
			h.Headers = map[string]string{}
		}
		h.Headers[name] = printable([]byte(value), textMax)
	}
	var cred *wire.Credential
	if authorization := headers["authorization"]; authorization != "" {
		scheme, _, _ := strings.Cut(authorization, " ")
		switch scheme = strings.ToLower(scheme); scheme {
		case "basic", "bearer":
			h.Auth = scheme
		default:
			h.Auth = "other"
		}
		cred = basicCredential(authorization)
	}
	if n, ok := contentLength(headers); ok {
		h.BodyDeclared = &n
	}
	if len(body) > 0 {
		if cred == nil {
			cred = postedCredential(headers["content-type"], body)
		}
		clean, changed := redact(body)
		h.BodyBytes, h.BodyExcerpt = len(body), printable(clean, excerptMax)
		if changed {
			h.Redacted = true
		} else {
			sum := sha256.Sum256(body)
			h.BodySHA256 = hex.EncodeToString(sum[:])
		}
	}
	return &wire.Detail{V: detailVersion, HTTP: h, Credential: cred}
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// contentLength is the Content-Length the head states, when it is a number of
// at most 15 digits.
func contentLength(headers map[string]string) (int64, bool) {
	text := headers["content-length"]
	if text == "" || len(text) > 15 {
		return 0, false
	}
	for _, c := range []byte(text) {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(text, 10, 64)
	return n, err == nil
}

// streamDetail is the detail of one TCP connection: data is what the client
// sent first (at most streamReadMax bytes), sent the bytes written to it.
func streamDetail(data []byte, sent int, elapsed time.Duration, truncated bool) *wire.Detail {
	s := &wire.StreamDetail{
		BytesIn:    len(data),
		BytesOut:   sent,
		DurationMS: int(min(max(elapsed.Milliseconds(), 0), 3600000)),
		Truncated:  truncated,
	}
	if len(data) > 0 {
		clean, changed := redact(data)
		s.Excerpt = printable(clean, excerptMax)
		if changed {
			s.Redacted = true
		} else {
			sum := sha256.Sum256(data)
			s.Hex, s.SHA256 = hex.EncodeToString(data[:min(len(data), hexBytes)]), hex.EncodeToString(sum[:])
		}
	}
	return &wire.Detail{V: detailVersion, Stream: s}
}
