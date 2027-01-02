package listener

import (
	"strings"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The FTP decoy (port 21): USER and PASS, refused with 530. With research
// capture the sign-in is accepted and the commands are answered without a
// data connection (425), so file names asked for and sent are recorded.

func serveFTP(cv *conv, h hit) *wire.Detail {
	var cred *wire.Credential
	var s session
	var verbs []string
	user := ""
	finish := func() *wire.Detail {
		d := cv.detail(facts("commands", strings.Join(verbs, ",")), fingerprint("ftp", strings.Join(first3(verbs), ",")))
		d.Credential, d.Session = cred, s.wire()
		return d
	}
	banner := h.p.listener.Banner
	if banner == "" || !strings.HasPrefix(banner, "220") {
		banner = "220 " + cv.persona().FTP + "\r\n"
	}
	if cv.write([]byte(banner)) != nil {
		return finish()
	}
	loggedIn, seen := false, h.visitor()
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
		if loggedIn {
			s.command(line)
		}
		reply := "530 Please login with USER and PASS.\r\n"
		switch verb {
		case "USER":
			user, reply = arg, "331 Please specify the password.\r\n"
		case "PASS":
			cv.signIn(&cred, protoCredential("ftp", user, []byte(arg)), finish)
			if cv.research && h.admits(seen, user, arg) {
				h.arrived(user, arg, finish)
				loggedIn, s.loggedIn, reply = true, true, "230 Login successful.\r\n"
			} else {
				reply = "530 Login incorrect.\r\n"
			}
		case "QUIT":
			cv.write([]byte("221 Goodbye.\r\n"))
			return finish()
		case "AUTH":
			reply = "530 Please login with USER and PASS.\r\n"
		case "SYST":
			reply = "215 UNIX Type: L8\r\n"
		case "FEAT":
			reply = "211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n UTF8\r\n211 End\r\n"
		}
		if loggedIn && verb != "PASS" {
			switch verb {
			case "PWD":
				reply = "257 \"/home/" + printable([]byte(user), 32) + "\" is the current directory\r\n"
			case "CWD", "TYPE", "MODE", "STRU", "OPTS":
				reply = "200 OK.\r\n"
			case "PASV", "EPSV", "PORT", "EPRT", "LIST", "NLST", "MLSD":
				reply = "425 Failed to establish connection.\r\n"
			case "RETR", "STOR", "APPE", "STOU", "SIZE", "DELE":
				s.file(arg)
				reply = "425 Failed to establish connection.\r\n"
			case "SITE":
				s.exploit = "ftp-site-command"
				reply = "500 Unknown SITE command.\r\n"
			case "SYST", "FEAT", "USER":
			default:
				reply = "502 Command not implemented.\r\n"
			}
		}
		if cv.write([]byte(reply)) != nil {
			return finish()
		}
	}
	return finish()
}
