package listener

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// Credential and session helpers of detail version 2. They mirror
// deceptionfield/capture.py (shape, password, credential, session,
// fingerprint); the limits and field names must stay equal in both.
const (
	detailV2        = 2
	maskMax         = 64
	passwordKeptMax = 120
	factsMax        = 16
	commandsMax     = 64
	commandMax      = 256
	urlsMax         = 16
	filesMax        = 16
	responseMax     = 1024
	detailMax       = 65536 // what the manager takes of one hit (capture.DETAIL_MAX)
)

// cleartextMethods are the methods whose password crosses the wire in clear
// (or reversibly, as MSSQL's), so a research agent may send it.
var cleartextMethods = map[string]bool{"basic": true, "form": true, "json": true, "ldap-simple": true,
	"mssql": true, "ftp": true, "telnet": true, "redis": true, "snmp-community": true, "ssh": true,
	"postgres": true, "mqtt": true, "smtp": true, "pop3": true, "mysql": true}

// shapeOf is a password's length, classes and mask: U upper, l lower, d
// digit, s anything else.
func shapeOf(secret []byte) *wire.Shape {
	var mask strings.Builder
	seen := map[byte]bool{}
	for _, c := range secret {
		k := byte('s')
		switch {
		case c >= 'A' && c <= 'Z':
			k = 'U'
		case c >= 'a' && c <= 'z':
			k = 'l'
		case c >= '0' && c <= '9':
			k = 'd'
		}
		seen[k] = true
		if mask.Len() < maskMax {
			mask.WriteByte(k)
		}
	}
	var classes strings.Builder
	for _, k := range []byte("Ulds") {
		if seen[k] {
			classes.WriteByte(k)
		}
	}
	return &wire.Shape{Length: min(len(secret), passwordMax), Classes: classes.String(), Mask: mask.String()}
}

// withSecret adds a password's length, digest, shape and cleartext to c. The
// cleartext leaves the agent only for research capture and a cleartext
// method (finish).
func withSecret(c *wire.Credential, secret []byte) {
	sum := sha256.Sum256(secret)
	n, d := min(len(secret), passwordMax), hex.EncodeToString(sum[:])[:8]
	p := printable(secret, passwordKeptMax)
	c.PasswordLength, c.PasswordDigest, c.Shape, c.Password = &n, &d, shapeOf(secret), &p
}

// protoCredential is a protocol decoy's sign-in. secret is nil when the
// protocol sent no password in clear.
func protoCredential(method, user string, secret []byte) *wire.Credential {
	c := &wire.Credential{Method: method, Username: printable([]byte(user), usernameMax)}
	if secret != nil {
		withSecret(c, secret)
	}
	return c
}

// fingerprint is 16 hex digits of the SHA-256 of how a client spoke, part by
// part: equal for every client built the same way (capture.fingerprint).
func fingerprint(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])[:16]
}

// facts keeps at most factsMax non-empty values, each printable and cut.
func facts(pairs ...string) map[string]string {
	out := map[string]string{}
	for i := 0; i+1 < len(pairs) && len(out) < factsMax; i += 2 {
		if pairs[i+1] != "" {
			out[pairs[i]] = printable([]byte(pairs[i+1]), textMax)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// session is what a research session recorded; nil when nothing happened.
type session struct {
	commands []string
	urls     []string
	files    []wire.SeenFile
	exploit  string
	loggedIn bool
	// The terminal frames, from castStart; castBytes is their text's total.
	cast      []wire.CastFrame
	castStart time.Time
	castBytes int
}

const (
	castFrames = 128   // frames kept of one session
	castText   = 512   // characters of one frame
	castTotal  = 16384 // characters of all of them
)

// frame records what a decoy shell wrote ("o") or a line the client typed
// ("i"; redacted as a command is). Control characters other than tab, CR and
// LF are dropped; past the bounds nothing more is kept.
func (s *session) frame(kind, text string) {
	if s == nil || len(s.cast) >= castFrames || s.castBytes >= castTotal || text == "" {
		return
	}
	if s.castStart.IsZero() {
		s.castStart = time.Now()
	}
	if kind == "i" {
		clean, _ := redact([]byte(text))
		text = string(clean)
	}
	var b strings.Builder
	for _, r := range text {
		if b.Len() >= castText || s.castBytes+b.Len() >= castTotal {
			break
		}
		if r == '\t' || r == '\r' || r == '\n' || (r >= 0x20 && r != 0x7f && !(r >= 0x80 && r < 0xa0)) {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return
	}
	t := int(min(max(time.Since(s.castStart).Milliseconds(), 0), 3600000))
	s.cast = append(s.cast, wire.CastFrame{T: t, K: kind, D: b.String()})
	s.castBytes += b.Len()
}

// command records one command, redacted as an excerpt is (an AUTH or PASS
// line keeps its verb only): a password reaches the manager only in the
// credential, which it encrypts.
func (s *session) command(line string) {
	if len(s.commands) < commandsMax {
		clean, _ := redact([]byte(line))
		s.commands = append(s.commands, printable(clean, commandMax))
	}
}

func (s *session) url(u string) {
	u = printable([]byte(u), textMax)
	if len(s.urls) < urlsMax && !contains(s.urls, u) {
		s.urls = append(s.urls, u)
	}
}

// file records a file a client sent, asked for or deleted.
func (s *session) file(name string) {
	name = printable([]byte(name), textMax)
	if len(s.files) < filesMax && !slices.ContainsFunc(s.files, func(f wire.SeenFile) bool { return f.Name == name }) {
		s.files = append(s.files, wire.SeenFile{Name: name})
	}
}

func (s *session) wire() *wire.Session {
	if s == nil || (len(s.commands) == 0 && len(s.urls) == 0 && len(s.files) == 0 && s.exploit == "" && !s.loggedIn && len(s.cast) == 0) {
		return nil
	}
	return &wire.Session{Commands: s.commands, URLs: s.urls, Files: s.files, Exploit: s.exploit, LoggedIn: s.loggedIn,
		Cast: s.cast}
}

// fit cuts a session until the manager takes its detail: it refuses one that
// is too large, and nothing a client sends may keep its hit from being
// recorded. The recording goes first, from its end; then commands.
func fit(d *wire.Detail) {
	s := d.Session
	if s == nil {
		return
	}
	for {
		raw, err := json.Marshal(d)
		if err != nil || len(raw) <= detailMax {
			return
		}
		one := *s // The decoy may go on with its own.
		switch {
		case len(one.Cast) > 0:
			one.Cast = one.Cast[:len(one.Cast)*3/4]
		case len(one.Commands) > 1:
			one.Commands = one.Commands[:len(one.Commands)*3/4]
		default:
			d.Session = nil
			return
		}
		s, d.Session = &one, &one
	}
}

// finish fits a detail to what the manager takes and what the agent may send:
// version 1 drops every version 2 field (and a credential or session on a
// connection, which version 1 cannot carry); without research capture a
// cleartext password and a session are dropped.
func finish(d *wire.Detail, version int, research bool) *wire.Detail {
	if d == nil {
		return nil
	}
	c := d.Credential
	if c != nil && (!research || !cleartextMethods[c.Method]) {
		c.Password = nil
	}
	if !research {
		d.Session = nil
	}
	if version >= detailV2 {
		d.V = detailV2
		fit(d)
		return d
	}
	d.V, d.Session = 1, nil
	if d.Stream != nil {
		d.Stream.Local, d.Stream.Facts, d.Stream.ToolFP = "", nil, ""
		d.Credential = nil
	}
	if d.HTTP != nil {
		d.HTTP.Local, d.HTTP.Generated = "", false
	}
	if c = d.Credential; c != nil {
		if !map[string]bool{"basic": true, "form": true, "json": true}[c.Method] {
			d.Credential = nil
		} else {
			c.Domain, c.Workstation, c.ClientName, c.Shape, c.Password, c.Challenge, c.Ntlm = "", "", "", nil, nil, nil, nil
		}
	}
	return d
}
