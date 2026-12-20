package listener

import (
	"fmt"
	"strings"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The Telnet decoy (port 23): a login prompt that refuses every attempt (at
// most three). With research capture the first sign-in is let into the fake
// shell. Telnet options are negotiated minimally and their order is part of
// the client fingerprint.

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
// options the client offered.
func telnetLine(cv *conv, opts *[]string) (string, error) {
	var out []byte
	for len(out) < 512 {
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
			return strings.TrimRight(string(out), "\r\x00"), nil
		case b == '\r':
			if next, err := cv.r.Peek(1); err == nil && (next[0] == '\n' || next[0] == 0) {
				cv.r.ReadByte()
				cv.in++
			}
			return string(out), nil
		case b == 0x7f || b == 0x08:
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, b)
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
	var opts []string
	var cred *wire.Credential
	var s session
	finish := func() *wire.Detail {
		d := cv.detail(facts("options", strings.Join(opts, ",")), fingerprint("telnet", strings.Join(opts, ",")))
		d.Credential, d.Session = cred, s.wire()
		return d
	}
	if cv.write([]byte{iac, will, 1, iac, will, 3, iac, do, 24, iac, do, 31}) != nil {
		return finish()
	}
	cv.write([]byte("\r\n" + p.Issue + "\r\n" + strings.ToLower(host) + " login: "))
	for attempt := 0; attempt < 3; attempt++ {
		if cv.round() != nil {
			return finish()
		}
		user, err := telnetLine(cv, &opts)
		if err != nil {
			return finish()
		}
		cv.write([]byte("Password: "))
		pass, err := telnetLine(cv, &opts)
		if err != nil {
			cred = protoCredential("telnet", user, nil)
			return finish()
		}
		cred = protoCredential("telnet", user, []byte(pass))
		if cv.research {
			s.loggedIn = true
			sh := newShell(host, &s, p)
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
				line, err := telnetLine(cv, &opts)
				if err != nil {
					return finish()
				}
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
