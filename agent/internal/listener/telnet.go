package listener

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The Telnet decoy (port 23): a login prompt that refuses every attempt (at
// most three). With research capture the first sign-in is let into the fake
// shell. Telnet options are negotiated minimally and their order is part of
// the client fingerprint.

const telnetAsks = 600 * time.Millisecond

const (
	iac  = 255
	will = 251
	wont = 252
	do   = 253
	dont = 254
	sb   = 250
	se   = 240
)

// telnetLine reads one input line, dropping Telnet commands and recording the
// options the client offered. With echo it writes back what is typed, as the
// server that offered to does, until the client asks it not to.
func telnetLine(cv *conv, opts *[]string, echo bool) (string, error) {
	var out, typed []byte
	show := func(b ...byte) {
		if echo && !cv.mute {
			typed = append(typed, b...)
		}
	}
	defer func() {
		if len(typed) > 0 {
			cv.write(typed)
		}
	}()
	for len(out) < 512 {
		if len(typed) > 0 && cv.r.Buffered() == 0 {
			if err := cv.write(typed); err != nil {
				return string(out), err
			}
			typed = nil
		}
		b, err := cv.r.ReadByte()
		if err != nil {
			return string(out), err
		}
		cv.in++
		switch {
		case b == iac:
			cmd, err := cv.r.ReadByte()
			if err != nil {
				return string(out), err
			}
			cv.in++
			switch cmd {
			case will, wont, do, dont:
				opt, err := cv.r.ReadByte()
				if err != nil {
					return string(out), err
				}
				cv.in++
				if opt == 1 && (cmd == do || cmd == dont) {
					cv.mute = cmd == dont
				}
				if len(*opts) < 16 {
					*opts = append(*opts, fmt.Sprintf("%d:%d", cmd, opt))
				}
			case sb:
				for i := 0; i < 256; i++ {
					c, err := cv.r.ReadByte()
					if err != nil {
						return string(out), err
					}
					cv.in++
					if c == se {
						break
					}
				}
			}
		case b == '\n':
			show('\r', '\n')
			return strings.TrimRight(string(out), "\r\x00"), nil
		case b == '\r':
			if next, err := cv.r.Peek(1); err == nil && (next[0] == '\n' || next[0] == 0) {
				cv.r.ReadByte()
				cv.in++
			}
			show('\r', '\n')
			return string(out), nil
		case b == 0x7f || b == 0x08:
			if len(out) > 0 {
				out = out[:len(out)-1]
				show(0x08, ' ', 0x08)
			}
		default:
			out = append(out, b)
			if b >= 0x20 {
				show(b)
			}
		}
	}
	return string(out), nil
}

func serveTelnet(cv *conv, h hit) *wire.Detail {
	p := cv.persona()
	host := p.Linux
	if h.p.listener.Banner != "" {
		_, host = names(h.p.listener.Banner, p)
	}
	seen := h.visitor()
	var opts []string
	var cred *wire.Credential
	var s session
	finish := func() *wire.Detail {
		d := cv.detail(facts(append([]string{"options", strings.Join(opts, ",")}, cv.typed.facts()...)...), fingerprint("telnet", strings.Join(opts, ",")))
		d.Credential, d.Session = cred, s.wire()
		return d
	}
	// As Linux' telnetd: it asks for these four first and goes on when the client
	// has answered. A bot that speaks no Telnet gets its prompt all the same, a
	// moment later.
	if cv.write([]byte{iac, do, 24, iac, do, 32, iac, do, 35, iac, do, 39}) != nil {
		return finish()
	}
	cv.c.SetReadDeadline(time.Now().Add(telnetAsks))
	_, err := cv.r.Peek(1)
	cv.c.SetReadDeadline(cv.until)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		return finish()
	}
	if cv.write([]byte{iac, will, 3, iac, do, 31, iac, do, 33, iac, will, 1}) != nil {
		return finish()
	}
	cv.write([]byte("\r\n" + p.Issue + "\r\n" + strings.ToLower(host) + " login: "))
	for attempt := 0; attempt < 3; attempt++ {
		if cv.round() != nil {
			return finish()
		}
		user, err := telnetLine(cv, &opts, true)
		if err != nil {
			return finish()
		}
		cv.write([]byte("Password: "))
		pass, err := telnetLine(cv, &opts, false)
		if err != nil {
			cv.signIn(&cred, protoCredential("telnet", user, nil), finish)
			return finish()
		}
		cv.signIn(&cred, protoCredential("telnet", user, []byte(pass)), finish)
		if cv.research && h.admits(seen, user, pass) {
			h.arrived(user, pass, finish)
			s.loggedIn = true
			sh := newShell(host, &s, p)
			seen.enter(sh)
			defer seen.leave(sh)
			sh.reply = func(command string) (string, bool) {
				return cv.reply(h.e, "shell", command, map[string]string{"host": sh.host, "os": p.OS,
					"kernel": p.Kernel, "user": sh.user, "cwd": sh.cwd})
			}
			welcome := "\r\n" + p.motdFor(strings.ToLower(host)) + p.lastLogin() + "\r\n"
			s.frame("o", welcome)
			cv.write([]byte(welcome))
			for cv.round() == nil {
				s.frame("o", sh.prompt())
				if cv.write([]byte(sh.prompt())) != nil {
					return finish()
				}
				asked := time.Now()
				cv.r.Peek(1)
				waited := time.Since(asked)
				here, _ := cv.r.Peek(cv.r.Buffered())
				whole := len(here) > 2 && bytes.ContainsAny(here, "\r\n")
				line, err := telnetLine(cv, &opts, true)
				if err != nil {
					return finish()
				}
				cv.typed.line(whole, waited)
				s.frame("i", line)
				out, exit := sh.run(line)
				s.frame("o", out)
				if out != "" && cv.write([]byte(out)) != nil {
					return finish()
				}
				if exit {
					s.frame("o", "logout\r\n")
					cv.write([]byte("logout\r\n"))
					return finish()
				}
			}
			return finish()
		}
		cv.write([]byte("\r\nLogin incorrect\r\n" + strings.ToLower(host) + " login: "))
	}
	return finish()
}
