package listener

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
)

// A fake shell for research capture (Telnet, FTP): a small Linux host with a
// seeded file system. It answers the commands intruders run first and records
// them; wget and curl print plausible output and record the URL, which the
// manager's fetch worker may retrieve. Nothing here touches the real host or
// the network.

type fakeShell struct {
	host, user, cwd string
	files           map[string]string
	s               *session
	// reply asks the manager's model for the output of a command the shell
	// does not know; nil without one (replies.go).
	reply func(command string) (string, bool)
}

func newShell(host string, s *session) *fakeShell {
	host = strings.ToLower(host)
	return &fakeShell{host: host, user: "root", cwd: "/root", s: s, files: map[string]string{
		"/root/.bash_history": "ls\nsystemctl status nginx\nmysql -u app -p\n",
		"/root/notes.txt":     "backup server: 10.0.0.12\nrotate keys before audit\n",
		"/etc/hostname":       host + "\n",
		"/etc/passwd":         "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nmysql:x:112:117:MySQL Server,,,:/nonexistent:/bin/false\nops:x:1000:1000:ops,,,:/home/ops:/bin/bash\n",
		"/etc/os-release":     "PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nID=ubuntu\n",
		"/var/www/html/.env":  "APP_ENV=production\nDB_HOST=10.0.0.21\nDB_USER=app\n",
		"/home/ops/deploy.sh": "#!/bin/sh\nrsync -a build/ web01:/var/www/html/\n",
		"/proc/cpuinfo":       "processor\t: 0\nmodel name\t: Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz\n",
	}}
}

func (sh *fakeShell) prompt() string {
	return fmt.Sprintf("%s@%s:%s# ", sh.user, sh.host, strings.Replace(sh.cwd, "/root", "~", 1))
}

func (sh *fakeShell) abs(p string) string {
	if p == "" || p == "~" {
		return "/root"
	}
	if !strings.HasPrefix(p, "/") {
		p = path.Join(sh.cwd, p)
	}
	return path.Clean(p)
}

func (sh *fakeShell) list(dir string) []string {
	seen := map[string]bool{}
	for name := range sh.files {
		if strings.HasPrefix(name, dir+"/") {
			rest := strings.TrimPrefix(name, dir+"/")
			seen[strings.Split(rest, "/")[0]] = true
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// run answers one command line; exit is true when the client asked to leave.
func (sh *fakeShell) run(line string) (out string, exit bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", false
	}
	sh.s.command(line)
	var outs []string
	for _, part := range strings.FieldsFunc(line, func(r rune) bool { return r == ';' || r == '&' || r == '|' }) {
		o, x := sh.one(strings.Fields(part))
		if o != "" {
			outs = append(outs, o)
		}
		if x {
			return strings.Join(outs, ""), true
		}
	}
	return strings.Join(outs, ""), false
}

func (sh *fakeShell) one(args []string) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	switch args[0] {
	case "exit", "logout", "quit":
		return "", true
	case "whoami":
		return sh.user + "\r\n", false
	case "id":
		return "uid=0(root) gid=0(root) groups=0(root)\r\n", false
	case "pwd":
		return sh.cwd + "\r\n", false
	case "hostname":
		return sh.host + "\r\n", false
	case "uname":
		if arg(1) == "-a" {
			return "Linux " + sh.host + " 5.15.0-105-generic #115-Ubuntu SMP Mon Apr 15 09:52:04 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux\r\n", false
		}
		return "Linux\r\n", false
	case "w", "uptime":
		return time.Now().UTC().Format("15:04:05") + " up 41 days,  3:12,  1 user,  load average: 0.08, 0.03, 0.01\r\n", false
	case "ps":
		return "    PID TTY          TIME CMD\r\n      1 ?        00:00:09 systemd\r\n    812 ?        00:01:44 nginx\r\n    944 ?        00:07:12 mysqld\r\n   2210 pts/0    00:00:00 bash\r\n", false
	case "cd":
		target := sh.abs(arg(1))
		if len(sh.list(target)) == 0 && target != "/" {
			return "bash: cd: " + arg(1) + ": No such file or directory\r\n", false
		}
		sh.cwd = target
		return "", false
	case "ls":
		dir := sh.cwd
		for _, a := range args[1:] {
			if !strings.HasPrefix(a, "-") {
				dir = sh.abs(a)
			}
		}
		names := sh.list(dir)
		if len(names) == 0 {
			return "", false
		}
		return strings.Join(names, "  ") + "\r\n", false
	case "cat":
		var b strings.Builder
		for _, a := range args[1:] {
			if text, ok := sh.files[sh.abs(a)]; ok {
				b.WriteString(strings.ReplaceAll(text, "\n", "\r\n"))
			} else {
				fmt.Fprintf(&b, "cat: %s: No such file or directory\r\n", a)
			}
		}
		return b.String(), false
	case "echo":
		return strings.Join(args[1:], " ") + "\r\n", false
	case "history":
		var b strings.Builder
		for i, c := range sh.s.commands {
			fmt.Fprintf(&b, "%5d  %s\r\n", i+1, c)
		}
		return b.String(), false
	case "wget", "curl", "tftp", "ftpget":
		for _, a := range args[1:] {
			if strings.Contains(a, "://") || (args[0] != "curl" && strings.Contains(a, ".") && !strings.HasPrefix(a, "-")) {
				u := a
				if !strings.Contains(u, "://") {
					u = "http://" + u
				}
				sh.s.url(u)
			}
		}
		if args[0] == "curl" {
			return "curl: (7) Failed to connect: Connection timed out\r\n", false
		}
		return "Connecting... failed: Connection timed out.\r\n", false
	case "chmod", "rm", "mkdir", "touch", "cp", "mv", "export", "unset", "kill", "nohup", "sleep", "head", "tail",
		"grep", "awk", "sed", "sort", "uniq", "wc", "cut", "tr", "crontab", "systemctl", "service":
		return "", false
	case "sh", "bash", "busybox", "python", "python3", "perl":
		if len(args) > 1 {
			return "", false
		}
		return "", false
	}
	if sh.reply != nil {
		if out, ok := sh.reply(strings.Join(args, " ")); ok {
			out = strings.ReplaceAll(strings.ReplaceAll(out, "\r\n", "\n"), "\n", "\r\n")
			if !strings.HasSuffix(out, "\r\n") {
				out += "\r\n"
			}
			return out, false
		}
	}
	return "bash: " + printable([]byte(args[0]), 64) + ": command not found\r\n", false
}
