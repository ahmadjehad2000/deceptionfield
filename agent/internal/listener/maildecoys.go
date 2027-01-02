package listener

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// --- SMTP (port 25 or 587) --------------------------------------------------------------------------------------
//
// A mail server. AUTH PLAIN and LOGIN carry the password in clear (base64);
// without research capture the decoy refuses them and refuses to relay. With
// it, it signs the client in and takes the message (it is never delivered):
// the sender, recipients and URLs are recorded, and a recipient outside the
// server's own domain is an open-relay attempt.

// mailNames are the mail server's host name and the domain it accepts mail
// for: the persona's.
func mailNames(p *Persona) (host, domain string) {
	domain = strings.ToLower(p.Domain) + ".local"
	if p.own {
		return p.Linux + "." + domain, domain
	}
	return "mail." + domain, domain
}

func serveSMTP(cv *conv, h hit) *wire.Detail {
	var cred *wire.Credential
	var s session
	helo := ""
	var verbs []string
	finish := func() *wire.Detail {
		d := cv.detail(facts("helo", helo, "commands", strings.Join(verbs, ",")), fingerprint("smtp", strings.Join(first3(verbs), ",")))
		d.Credential, d.Session = cred, s.wire()
		return d
	}
	smtpDomain, mailDomain := mailNames(cv.persona())
	if cv.write([]byte("220 "+smtpDomain+" "+cv.persona().SMTP+"\r\n")) != nil {
		return finish()
	}
	for cv.round() == nil {
		line, err := cv.line(1024)
		if err != nil {
			return finish()
		}
		verb, arg, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		if len(verbs) < 16 {
			verbs = append(verbs, printable([]byte(verb), 12))
		}
		reply := "502 5.5.2 Error: command not recognized\r\n"
		switch verb {
		case "EHLO", "HELO":
			helo = printable([]byte(arg), 120)
			reply = "250-" + smtpDomain + "\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-AUTH PLAIN LOGIN\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250 SMTPUTF8\r\n"
			if verb == "HELO" {
				reply = "250 " + smtpDomain + "\r\n"
			}
		case "AUTH":
			mech, initial, _ := strings.Cut(arg, " ")
			user, pass := "", ""
			switch strings.ToUpper(mech) {
			case "PLAIN":
				if initial == "" {
					if cv.write([]byte("334 \r\n")) != nil {
						return finish()
					}
					initial, _ = cv.line(1024)
				}
				raw, _ := base64.StdEncoding.DecodeString(initial)
				parts := strings.SplitN(string(raw), "\x00", 3)
				if len(parts) == 3 {
					user, pass = parts[1], parts[2]
				}
			case "LOGIN":
				u := initial
				if u == "" {
					if cv.write([]byte("334 VXNlcm5hbWU6\r\n")) != nil {
						return finish()
					}
					u, _ = cv.line(1024)
				}
				if cv.write([]byte("334 UGFzc3dvcmQ6\r\n")) != nil {
					return finish()
				}
				p, _ := cv.line(1024)
				ub, _ := base64.StdEncoding.DecodeString(u)
				pb, _ := base64.StdEncoding.DecodeString(p)
				user, pass = string(ub), string(pb)
			default:
				reply = "504 5.5.4 Unrecognized authentication type\r\n"
			}
			if user != "" || pass != "" {
				cv.signIn(&cred, protoCredential("smtp", user, []byte(pass)), finish)
				reply = "535 5.7.8 Error: authentication failed: authentication failure\r\n"
				if cv.research {
					s.loggedIn = true
					reply = "235 2.7.0 Authentication successful\r\n"
				}
			}
		case "MAIL":
			reply = "250 2.1.0 Ok\r\n"
			if cv.research {
				s.command("MAIL " + arg)
			}
		case "RCPT":
			to := strings.ToLower(arg)
			outside := strings.Contains(to, "@") && !strings.HasSuffix(strings.Trim(to, "<> "), "@"+mailDomain) &&
				!strings.HasSuffix(strings.Trim(to, "<> "), "@"+smtpDomain)
			if cv.research {
				s.command("RCPT " + arg)
				reply = "250 2.1.5 Ok\r\n"
				if outside && !s.loggedIn {
					s.exploit = "smtp-open-relay"
				}
			} else if outside {
				reply = "554 5.7.1 <" + printable([]byte(strings.Trim(strings.TrimPrefix(to, "to:"), "<> ")), 80) + ">: Relay access denied\r\n"
			} else {
				reply = "550 5.1.1 Recipient address rejected: User unknown in local recipient table\r\n"
			}
		case "DATA":
			if !cv.research {
				reply = "554 5.5.1 Error: no valid recipients\r\n"
				break
			}
			if cv.write([]byte("354 End data with <CR><LF>.<CR><LF>\r\n")) != nil {
				return finish()
			}
			size, subject := 0, ""
			for i := 0; i < 20000; i++ {
				l, err := cv.line(4096)
				if err != nil {
					return finish()
				}
				if l == "." {
					break
				}
				size += len(l) + 2
				if subject == "" && strings.HasPrefix(strings.ToLower(l), "subject:") {
					subject = strings.TrimSpace(l[8:])
				}
				for _, u := range urlsIn(l) {
					s.url(u)
				}
			}
			s.command(fmt.Sprintf("DATA %d bytes, subject %s", size, printable([]byte(subject), 120)))
			reply = "250 2.0.0 Ok: queued as " + postfixQueueID() + "\r\n"
		case "RSET", "NOOP":
			reply = "250 2.0.0 Ok\r\n"
		case "VRFY":
			reply = "252 2.0.0 " + printable([]byte(arg), 64) + "\r\n"
		case "STARTTLS":
			reply = "454 4.7.0 TLS not available due to local problem\r\n"
		case "QUIT":
			cv.write([]byte("221 2.0.0 Bye\r\n"))
			return finish()
		}
		if cv.write([]byte(reply)) != nil {
			return finish()
		}
	}
	return finish()
}

// --- POP3 (port 110) -------------------------------------------------------------------------------------------
//
// USER and PASS carry the password in clear. Without research capture the
// decoy refuses it; with it, the mailbox holds two messages, and what the
// client reads is recorded.

// popMessages are the mails in p's mailbox: who wrote them, when and what
// about is drawn.
func popMessages(p *Persona) (out []string) {
	d := p.stream("pop3")
	host, domain := mailNames(p)
	_, _, to := p.person("pop3/owner")
	db, server := p.DBs[0], p.Linux
	texts := d.some(2+d.n(3), []string{
		"VPN certificate|The new VPN profile is on the share, please import it before " + d.pick([]string{"Friday", "the weekend", "Monday", "the end of the month"}) + ".",
		"Payroll export|The export for " + p.LastLogin.Format("January") + " is ready in the payroll system.",
		"Maintenance on " + server + "|" + server + " will be down for updates on " + p.LastLogin.AddDate(0, 0, 9).Format("2 January") + " from " + fmt.Sprint(18+d.n(5)) + ":00.",
		"Access to " + db + "|I have added you to the " + db + " group. Sign out and in again and it should work.",
		"Invoice " + fmt.Sprint(20000+d.n(70000)) + "|Could you check this one before I send it? The total looks wrong to me.",
		"Meeting moved|We moved it to " + fmt.Sprint(9+d.n(8)) + ":30, room " + fmt.Sprint(1+d.n(4)) + "." + fmt.Sprint(10+d.n(20)) + ".",
		"New phone list|The new list is in the usual folder. My extension is now " + fmt.Sprint(100+d.n(800)) + ".",
		"Backup report " + server + "|Last night's backup of " + db + " finished with " + fmt.Sprint(1+d.n(9)) + " warnings.",
	})
	for i, t := range texts {
		subject, body, _ := strings.Cut(t, "|")
		first, _, from := p.person(fmt.Sprint("pop3/", i))
		at := p.LastLogin.AddDate(0, 0, -2*i-d.n(3)).Add(time.Duration(d.n(30000)) * time.Second)
		out = append(out, fmt.Sprintf("Return-Path: <%[1]s>\r\nReceived: by %[10]s (Postfix, from userid 1000)\r\n\tid %[3]s; %[4]s\r\nDate: %[4]s\r\nFrom: %[1]s\r\nTo: %[5]s\r\nSubject: %[6]s\r\nMessage-Id: <%[7]s@%[2]s>\r\n\r\nHi,\r\n\r\n%[8]s\r\n\r\n%[9]s\r\n",
			from, domain, strings.ToUpper(d.hex(5)), at.Format("Mon, 02 Jan 2006 15:04:05 -0700"), to, subject, d.hex(10), body, first, host))
	}
	return out
}

func servePOP3(cv *conv, h hit) *wire.Detail {
	var cred *wire.Credential
	var s session
	user := ""
	var verbs []string
	finish := func() *wire.Detail {
		d := cv.detail(facts("commands", strings.Join(verbs, ",")), fingerprint("pop3", strings.Join(first3(verbs), ",")))
		d.Credential, d.Session = cred, s.wire()
		return d
	}
	if cv.write([]byte("+OK "+cv.persona().POP3+"\r\n")) != nil {
		return finish()
	}
	messages, seen := popMessages(cv.persona()), h.visitor()
	gone := seen.mailGone()
	marked := map[int]bool{}
	domain := strings.ToLower(cv.persona().Domain) + ".local"
	written := make([]bool, len(messages))
	for cv.round() == nil {
		line, err := cv.line(512)
		if err != nil {
			return finish()
		}
		verb, arg, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		if len(verbs) < 16 {
			verbs = append(verbs, printable([]byte(verb), 8))
		}
		reply := "-ERR Unknown command.\r\n"
		switch verb {
		case "CAPA":
			reply = "+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\nUSER\r\nSASL PLAIN LOGIN\r\n.\r\n"
		case "USER":
			user, reply = arg, "+OK\r\n"
		case "PASS":
			cv.signIn(&cred, protoCredential("pop3", user, []byte(arg)), finish)
			reply = "-ERR [AUTH] Authentication failed.\r\n"
			if cv.research && h.admits(seen, user, arg) {
				h.arrived(user, arg, finish)
				s.loggedIn = true
				reply = "+OK Logged in.\r\n"
			}
		case "APOP":
			name, _, _ := strings.Cut(arg, " ")
			cv.signIn(&cred, protoCredential("pop3", name, nil), finish)
			reply = "-ERR [AUTH] Authentication failed.\r\n"
		case "STAT", "LIST", "UIDL", "RETR", "TOP", "DELE":
			if !s.loggedIn {
				reply = "-ERR Unknown command.\r\n"
				break
			}
			s.command(line)
			switch verb {
			case "STAT":
				total, n := 0, 0
				for i, m := range messages {
					if !gone[i] && !marked[i] {
						total += len(popBody(m))
						n++
					}
				}
				reply = fmt.Sprintf("+OK %d %d\r\n", n, total)
			case "LIST":
				reply = ""
				n := 0
				for i, m := range messages {
					if !gone[i] && !marked[i] {
						reply += fmt.Sprintf("%d %d\r\n", mailNumber(i, gone), len(popBody(m)))
						n++
					}
				}
				reply = fmt.Sprintf("+OK %d messages:\r\n%s.\r\n", n, reply)
			case "UIDL":
				reply = "+OK\r\n"
				born := uint32(cv.persona().Pulled.Unix()) // Dovecot's: the message's number and the mailbox's.
				for i := range messages {
					if gone[i] || marked[i] {
						continue
					}
					reply += fmt.Sprintf("%d %08x%08x\r\n", mailNumber(i, gone), 40+int(cv.persona().Seed>>9%900)+i, born)
				}
				reply += ".\r\n"
			case "RETR", "TOP":
				n := 0
				fmt.Sscanf(arg, "%d", &n)
				n = mailIndex(n, len(messages), gone)
				if n < 1 || n > len(messages) || marked[n-1] {
					reply = "-ERR There's no message " + printable([]byte(arg), 8) + ".\r\n"
					break
				}
				if !written[n-1] {
					written[n-1] = true
					if text, ok := cv.reply(h.e, "pop3", messages[n-1], map[string]string{"user": user,
						"domain": domain, "message": fmt.Sprint(n)}); ok && strings.Contains(text, "\n\n") {
						messages[n-1] = text
					}
				}
				body := popBody(messages[n-1])
				reply = fmt.Sprintf("+OK %d octets\r\n%s.\r\n", len(body), body)
			case "DELE":
				n := 0
				fmt.Sscanf(arg, "%d", &n)
				if n = mailIndex(n, len(messages), gone); n < 1 || n > len(messages) || marked[n-1] {
					reply = "-ERR There's no message " + printable([]byte(arg), 8) + ".\r\n"
					break
				}
				marked[n-1] = true
				reply = "+OK Marked to be deleted.\r\n"
			}
		case "NOOP":
			reply = "+OK\r\n"
		case "QUIT":
			if len(marked) > 0 {
				seen.mailDrop(marked)
				cv.write([]byte("+OK Logging out, messages deleted.\r\n"))
				return finish()
			}
			cv.write([]byte("+OK Logging out.\r\n"))
			return finish()
		}
		if cv.write([]byte(reply)) != nil {
			return finish()
		}
	}
	return finish()
}

// popBody is a message as RETR sends it: CRLF line ends, and a line that
// starts with a dot doubled (RFC 1939).
func popBody(m string) string {
	lines := strings.Split(strings.ReplaceAll(m, "\r\n", "\n"), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, ".") {
			lines[i] = "." + l
		}
	}
	out := strings.Join(lines, "\r\n")
	if !strings.HasSuffix(out, "\r\n") {
		out += "\r\n"
	}
	return out
}

// postfixQueueID is a long Postfix queue id: 12 characters of its alphabet.
func postfixQueueID() string {
	const alphabet = "0123456789BCDFGHJKLMNPQRSTVWXYZbcdfghjklmnpqrstvwxyz"
	b := make([]byte, 12)
	rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}
