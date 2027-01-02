package listener

import (
	"encoding/binary"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// What is behind the SSH decoy for a sign-in with a planted password, with
// research capture: the connection protocol (RFC 4254) as far as a shell and
// single commands need it, over the fake shell the Telnet decoy has. Nothing
// is forwarded, and no file is carried: whoever asks is refused as by an sshd
// that is set up so, and the request is on record.

const (
	sshAuthSuccess    = 52
	sshGlobalRequest  = 80
	sshGlobalFailure  = 82
	sshChannelOpen    = 90
	sshChannelOpened  = 91
	sshChannelRefused = 92
	sshWindowAdjust   = 93
	sshChannelData    = 94
	sshChannelEOF     = 96
	sshChannelClose   = 97
	sshChannelRequest = 98
	sshChannelSuccess = 99
	sshChannelFailure = 100

	sshStays        = 20 * time.Minute // of a session, whatever happens in it
	sshIdles        = 5 * time.Minute  // without a word from the client
	sshSessionReads = 20000            // packets of one
	sshChannels     = 10               // sshd's MaxSessions
	sshWindow       = 2 << 20
	sshChunk        = 32 << 10
)

type sshChannel struct {
	peer   uint32 // the client's number for it
	window int64  // what the client takes still
	most   int    // in one packet
	taken  int    // of our window
	sh     *fakeShell
	tty    bool
	typing bool // a shell runs: what comes is typed
	line   []rune
	part   []byte // the start of a character, or of an escape
	last   byte
	first  time.Time // when its line began
	asked  time.Time // when the prompt went out
	begun  bool      // its line has characters of an earlier packet
}

type sshSession struct {
	s        *sshConn
	cv       *conv
	h        hit
	seen     *visitor
	kept     *session
	user     string
	channels map[uint32]*sshChannel
	next     uint32
	opened   int
}

// serveShell is the rest of the connection after the sign-in.
func (s *sshConn) serveShell(h hit, seen *visitor, kept *session, user string) {
	cv := s.cv
	end := time.Now().Add(sshStays)
	s.read = sshMessages - sshSessionReads // A session is more than the sign-in's few packets.
	o := &sshSession{s: s, cv: cv, h: h, seen: seen, kept: kept, user: user, channels: map[uint32]*sshChannel{}}
	defer func() {
		for _, c := range o.channels {
			o.leave(c)
		}
	}()
	for {
		until := time.Now().Add(sshIdles)
		if until.After(end) {
			until = end
		}
		cv.c.SetDeadline(until)
		m, err := s.next()
		if err != nil || len(m) == 0 || m[0] == sshDisconnect || !o.handle(m) {
			return
		}
	}
}

func (o *sshSession) leave(c *sshChannel) {
	if c.sh != nil {
		o.seen.leave(c.sh)
	}
}

// number appends the client's number for c to a message.
func (c *sshChannel) msg(kind byte) []byte {
	return binary.BigEndian.AppendUint32([]byte{kind}, c.peer)
}

// handle answers one message; false ends the connection.
func (o *sshSession) handle(m []byte) bool {
	r := &sshReader{b: m[1:], ok: true}
	word := func() uint32 {
		b := r.take(4)
		if len(b) < 4 {
			return 0
		}
		return binary.BigEndian.Uint32(b)
	}
	switch m[0] {
	case sshIgnore, sshDebug, sshUnimplemented, sshExtInfo:
		return true
	case sshGlobalRequest:
		name := string(r.str())
		if name == "tcpip-forward" {
			o.kept.command("forward " + printable([]byte(r.str()), 80))
			r.b = nil
			return o.s.send([]byte{sshGlobalFailure}) == nil
		}
		return !r.flag() || o.s.send([]byte{sshGlobalFailure}) == nil
	case sshChannelOpen:
		kind, peer, window, most := string(r.str()), word(), word(), word()
		if !r.ok {
			return false
		}
		refuse := func(code uint32, why string) bool {
			out := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32([]byte{sshChannelRefused}, peer), code)
			return o.s.send(sshString(sshString(out, []byte(why)), nil)) == nil
		}
		if kind == "direct-tcpip" {
			host := printable([]byte(r.str()), 120)
			o.kept.command("forward " + host + ":" + strconv.Itoa(int(word())))
			return refuse(1, "open failed")
		}
		if kind != "session" {
			return refuse(3, "unknown channel type")
		}
		if len(o.channels) >= sshChannels || o.opened >= 200 {
			return refuse(2, "open failed")
		}
		o.opened++
		c := &sshChannel{peer: peer, window: int64(window), most: int(min(max(most, 256), sshChunk))}
		id := o.next
		o.next++
		o.channels[id] = c
		out := binary.BigEndian.AppendUint32(c.msg(sshChannelOpened), id)
		out = binary.BigEndian.AppendUint32(out, sshWindow)
		return o.s.send(binary.BigEndian.AppendUint32(out, sshChunk)) == nil
	case sshWindowAdjust, sshChannelData, sshChannelEOF, sshChannelClose, sshChannelRequest:
		id := word()
		c := o.channels[id]
		if c == nil || !r.ok {
			return r.ok
		}
		switch m[0] {
		case sshWindowAdjust:
			c.window += int64(word())
		case sshChannelData:
			data := r.str()
			c.taken += len(data)
			if c.taken > sshWindow/2 {
				if o.s.send(binary.BigEndian.AppendUint32(c.msg(sshWindowAdjust), uint32(c.taken))) != nil {
					return false
				}
				c.taken = 0
			}
			if c.typing {
				return o.typed(id, c, data)
			}
		case sshChannelEOF:
			if c.typing {
				return o.finish(id, c)
			}
		case sshChannelClose:
			o.leave(c)
			delete(o.channels, id)
			return o.s.send(c.msg(sshChannelClose)) == nil
		case sshChannelRequest:
			return o.request(id, c, r)
		}
		return true
	case sshKexInit: // To agree on new keys takes a client hours; none of ours stays so long.
		return false
	}
	return o.s.send(binary.BigEndian.AppendUint32([]byte{sshUnimplemented}, o.s.in.seq-1)) == nil
}

func (o *sshSession) request(id uint32, c *sshChannel, r *sshReader) bool {
	kind, want := string(r.str()), r.flag()
	if !r.ok {
		return false
	}
	answer := func(good bool) bool {
		if !want {
			return true
		}
		if good {
			return o.s.send(c.msg(sshChannelSuccess)) == nil
		}
		return o.s.send(c.msg(sshChannelFailure)) == nil
	}
	busy := c.sh != nil
	switch kind {
	case "pty-req":
		c.tty = true
		return answer(!busy)
	case "env", "signal", "window-change", "xon-xoff":
		return answer(kind == "window-change")
	case "exec", "shell":
		command := string(r.str())
		if busy || kind == "exec" && !r.ok {
			return answer(false)
		}
		if !answer(true) {
			return false
		}
		o.open(c)
		if kind == "exec" {
			out, _ := c.sh.run(clip(command, 8192))
			if !o.say(c, out) {
				return false
			}
			return o.finish(id, c)
		}
		c.typing, c.asked = true, time.Now()
		if c.tty {
			p := o.cv.persona()
			return o.say(c, p.motdFor(strings.ToLower(c.sh.host))+p.lastLogin()+"\r\n"+c.sh.prompt())
		}
		return true
	case "subsystem":
		o.kept.command("subsystem " + printable(r.str(), 40))
		return answer(false)
	}
	return answer(false)
}

// open gives the channel its shell, as the user who signed in.
func (o *sshSession) open(c *sshChannel) {
	p := o.cv.persona()
	c.sh = newShell(p.Linux, o.kept, p)
	c.sh.as(o.user)
	o.seen.enter(c.sh)
	sh := c.sh
	sh.reply = func(command string) (string, bool) {
		return o.cv.reply(o.h.e, "shell", command, map[string]string{"host": sh.host, "os": p.OS, "kernel": p.Kernel, "user": sh.user, "cwd": sh.cwd})
	}
}

// say sends what a command printed. Without a terminal a line ends as the
// program ended it.
func (o *sshSession) say(c *sshChannel, text string) bool {
	if text == "" {
		return true
	}
	o.kept.frame("o", text)
	if !c.tty {
		text = strings.ReplaceAll(text, "\r\n", "\n")
	}
	for len(text) > 0 {
		n := min(len(text), c.most, sshChunk)
		if c.window < int64(n) {
			if c.window <= 0 {
				return true // It takes no more: the rest is lost, as on a terminal that is closed.
			}
			n = int(c.window)
		}
		if o.s.send(sshString(c.msg(sshChannelData), []byte(text[:n]))) != nil {
			return false
		}
		c.window -= int64(n)
		text = text[n:]
	}
	return true
}

// finish ends a channel as sshd does: how the program ended, no more data,
// closed.
func (o *sshSession) finish(id uint32, c *sshChannel) bool {
	status := 0
	if c.sh != nil {
		status = c.sh.status
	}
	out := append(sshString(c.msg(sshChannelRequest), []byte("exit-status")), 0)
	if o.s.send(binary.BigEndian.AppendUint32(out, uint32(status))) != nil || o.s.send(c.msg(sshChannelEOF)) != nil {
		return false
	}
	o.leave(c)
	c.typing, c.sh = false, nil
	return o.s.send(c.msg(sshChannelClose)) == nil
}

// typed takes what a person or a program types into a shell.
func (o *sshSession) typed(id uint32, c *sshChannel, data []byte) bool {
	echo := func(s string) bool { return !c.tty || o.say(c, s) }
	if len(c.line) == 0 {
		c.first = time.Now()
	}
	for _, b := range data {
		if len(c.part) > 0 && c.part[0] == 0x1b { // An arrow key and its like: nothing to do.
			if c.part = append(c.part, b); len(c.part) > 2 && b >= 0x40 || len(c.part) == 2 && b != '[' && b != 'O' || len(c.part) > 16 {
				c.part = nil
			}
			continue
		}
		before := c.last
		c.last = b
		switch {
		case b == 0x1b:
			c.part = []byte{b}
		case b == '\n' && before == '\r':
		case b == '\r' || b == '\n':
			line := string(c.line)
			o.cv.typed.line(!c.begun && len(c.line) > 1, c.first.Sub(c.asked))
			c.begun = false
			c.line = nil
			o.kept.frame("i", line)
			if !echo("\r\n") {
				return false
			}
			out, exit := c.sh.run(line)
			if !o.say(c, out) {
				return false
			}
			if exit {
				if !echo("logout\r\n") {
					return false
				}
				return o.finish(id, c)
			}
			c.asked = time.Now()
			c.first = c.asked
			if !echo(c.sh.prompt()) {
				return false
			}
		case b == 3: // ^C
			c.line = nil
			if !echo("^C\r\n" + c.sh.prompt()) {
				return false
			}
		case b == 4: // ^D
			if len(c.line) == 0 {
				if !echo("logout\r\n") {
					return false
				}
				return o.finish(id, c)
			}
		case b == 0x15: // ^U
			if !echo(strings.Repeat("\b \b", len(c.line))) {
				return false
			}
			c.line = nil
		case b == 0x7f || b == 8:
			if n := len(c.line); n > 0 {
				c.line = c.line[:n-1]
				if !echo("\b \b") {
					return false
				}
			}
		case b == '\t' || b >= 0x20:
			c.part = append(c.part, b)
			if !utf8.FullRune(c.part) {
				continue
			}
			letter, _ := utf8.DecodeRune(c.part)
			if c.part = nil; len(c.line) < 4096 {
				c.line = append(c.line, letter)
				if b != '\t' && !echo(string(letter)) {
					return false
				}
			}
		}
	}
	c.begun = len(c.line) > 0
	return true
}
