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
	p               *Persona
	// reply asks the manager's model for the output of a command the shell
	// does not know; nil without one (replies.go).
	reply func(command string) (string, bool)
}

// newShell seeds the file system from the persona, so no two deployments
// hold the same files, addresses or account names.
func newShell(host string, s *session, p *Persona) *fakeShell {
	host = strings.ToLower(host)
	admin := p.Admin
	return &fakeShell{host: host, user: "root", cwd: "/root", s: s, p: p, files: map[string]string{
		"/root/.bash_history": "ls\nsystemctl status nginx\nmysql -u app -p\n",
		"/root/notes.txt":     "backup server: " + p.lan(12+int(p.Seed%40)) + "\nrotate keys before audit\n",
		"/etc/hostname":       host + "\n",
		"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
			"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nmysql:x:112:117:MySQL Server,,,:/nonexistent:/bin/false\n" +
			admin + ":x:1000:1000:" + admin + ",,,:/home/" + admin + ":/bin/bash\n",
		"/etc/os-release":               "PRETTY_NAME=\"" + p.OS + "\"\nID=" + p.OSID + "\nVERSION_ID=\"" + p.OSVersion + "\"\n",
		"/var/www/html/.env":            "APP_ENV=production\nDB_HOST=" + p.lan(21+int(p.Seed>>8%30)) + "\nDB_USER=app\n",
		"/home/" + admin + "/deploy.sh": "#!/bin/sh\nrsync -a build/ " + p.Linux + ":/var/www/html/\n",
		"/proc/cpuinfo":                 "processor\t: 0\nmodel name\t: " + p.CPU + "\n",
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
			return "Linux " + sh.host + " " + sh.p.Kernel + " " + sh.p.KernelBuild + " x86_64 x86_64 x86_64 GNU/Linux\r\n", false
		}
		return "Linux\r\n", false
	case "w", "uptime":
		up := time.Since(sh.p.LastLogin.AddDate(0, 0, -sh.p.UptimeDays))
		return fmt.Sprintf("%s up %d days, %2d:%02d,  1 user,  load average: 0.%02d, 0.%02d, 0.%02d\r\n",
			time.Now().UTC().Format("15:04:05"), int(up.Hours())/24, int(up.Hours())%24, int(up.Minutes())%60,
			3+time.Now().Second()%20, 2+time.Now().Second()%9, 1+time.Now().Second()%5), false
	case "ps":
		return fmt.Sprintf("    PID TTY          TIME CMD\r\n      1 ?        00:00:%02d systemd\r\n%7d ?        00:%02d:%02d nginx\r\n%7d ?        00:%02d:%02d mysqld\r\n%7d pts/0    00:00:00 bash\r\n",
			5+sh.p.UptimeDays%50, sh.p.PIDs[0], sh.p.UptimeDays%60, sh.p.PIDs[0]%60, sh.p.PIDs[1], sh.p.UptimeDays/3%60,
			sh.p.PIDs[1]%60, sh.p.PIDs[2]), false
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
