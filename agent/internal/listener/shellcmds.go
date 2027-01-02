package listener

import (
	"crypto/md5" // #nosec G501 -- md5sum prints it
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// What the fake shell's commands print. A command takes its arguments, its
// own name first, and what a pipe hands it, and gives what it prints and what
// it complains of.

type shellCmd func(sh *fakeShell, args []string, stdin string, depth int) (stdout, stderr string)

var shellCommands map[string]shellCmd

// quiet are commands that do their work without a word.
func quiet(*fakeShell, []string, string, int) (string, string) { return "", "" }

func says(text string) shellCmd {
	return func(*fakeShell, []string, string, int) (string, string) { return text, "" }
}

func init() { // In init: some of them run others.
	shellCommands = map[string]shellCmd{
		"whoami": shWho1, "pwd": func(sh *fakeShell, _ []string, _ string, _ int) (string, string) { return sh.cwd + "\n", "" },
		"id": shID, "hostname": shHostname, "uname": shUname, "uptime": shUptime, "w": shW, "who": shWho, "last": shLast, "date": shDate,
		"ps": shPs, "nproc": shNproc, "free": shFree, "df": shDf, "lscpu": shLscpu, "mount": shMount, "ip": shIP, "ifconfig": shIfconfig,
		"ss": shSockets, "netstat": shSockets, "tty": says("/dev/pts/0\n"), "groups": shWho1, "arch": says("x86_64\n"),
		"lsb_release": shRelease, "stty": quiet, "getconf": shNproc,
		"cd": shCd, "ls": shLs, "dir": shLs, "cat": shCat, "more": shCat, "less": shCat, "tac": shTac, "touch": shTouch, "mkdir": shMkdir, "rm": shRm,
		"rmdir": shRm, "cp": shCp, "mv": shCp, "chmod": shChmod, "chown": quiet, "chattr": quiet, "lsattr": quiet, "ln": quiet, "tee": shTee,
		"dd": shDd, "stat": shStat, "file": shFile, "find": shFind, "du": shDu, "readlink": shReadlink, "basename": shBasename, "dirname": shBasename,
		"mktemp": shMktemp, "md5sum": shSums, "sha256sum": shSums,
		"echo": shEcho, "printf": shPrintf, "grep": shGrep, "egrep": shGrep, "fgrep": shGrep, "head": shHead, "tail": shHead, "wc": shWc, "sort": shSort,
		"uniq": shUniq, "cut": shCut, "tr": shTr, "awk": shAwk, "gawk": shAwk, "sed": shSed, "xargs": shXargs, "seq": shSeq, "base64": shBase64,
		"strings": shCat, "xxd": quiet, "clear": says("\x1b[H\x1b[2J"),
		"wget": shWget, "curl": shCurl, "tftp": shTftp, "ftpget": shFtpget, "ftp": shReach, "ssh": shReach, "scp": shReach, "telnet": shReach, "nc": shReach,
		"mysql": shReach, "ping": shReach,
		"sh": shSh, "bash": shSh, "dash": shSh, "busybox": shBusybox, "eval": shEval, "source": shSource, ".": shSource, "which": shWhich, "type": shWhich,
		"python": quiet, "python3": quiet, "perl": quiet, "php": quiet, "timeout": shTimeout,
		"history": shHistory, "export": shExport, "set": shEnv, "env": shEnv, "printenv": shEnv, "unset": shUnset, "alias": quiet, "ulimit": says("unlimited\n"),
		"umask": says("0022\n"), "true": quiet, ":": quiet, "false": shFalse, "test": shTest, "[": shTest, "[[": shTest, "enable": shEnable, "sleep": quiet, "wait": quiet,
		"kill": quiet, "pkill": quiet, "killall": shKillall, "pgrep": shFalse, "jobs": quiet, "bg": quiet, "fg": quiet, "shopt": quiet, "trap": quiet, "read": quiet,
		"crontab": shCrontab, "systemctl": shService, "service": shService, "iptables": shIptables, "useradd": quiet, "usermod": quiet, "chpasswd": quiet,
		"userdel": quiet, "groupadd": quiet, "passwd": shPasswd, "apt": shApt, "apt-get": shApt, "yum": shApt, "dnf": shApt, "su": shSu, "dmesg": quiet,
		"journalctl": says("-- No entries --\n"), "tar": quiet, "gzip": quiet, "gunzip": quiet, "unzip": quiet, "nano": quiet, "vi": quiet, "vim": quiet, "sync": quiet,
		"mkfs": quiet, "umount": quiet, "update-rc.d": quiet, "reboot": quiet, "shutdown": quiet,
	}
}

// options splits arguments into flags ("-la" is l and a) and the rest; the
// flags in valued take the next argument, or what is joined to them.
func options(args []string, valued string) (flags map[byte]string, rest []string) {
	flags = map[byte]string{}
	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return flags, append(rest, args[i+1:]...)
		}
		if len(a) < 2 || a[0] != '-' {
			rest = append(rest, a)
			continue
		}
		if a[1] == '-' {
			continue
		}
		for k := 1; k < len(a); k++ {
			if strings.IndexByte(valued, a[k]) < 0 {
				flags[a[k]] = "yes"
				continue
			}
			if flags[a[k]] = a[k+1:]; k+1 == len(a) && i+1 < len(args) {
				i++
				flags[a[k]] = args[i]
			}
			break
		}
	}
	return flags, rest
}

func (sh *fakeShell) fail(status int, format string, a ...any) (string, string) {
	sh.status = status
	return "", fmt.Sprintf(format, a...)
}

// texts is what a filter works on: the files named, or what the pipe hands it.
func (sh *fakeShell) texts(cmd string, names []string, stdin string) (string, string) {
	if len(names) == 0 {
		return stdin, ""
	}
	var out, bad strings.Builder
	for _, name := range names {
		if name == "-" {
			out.WriteString(stdin)
			continue
		}
		f := sh.fs[sh.abs(name)]
		switch {
		case f == nil:
			sh.status = 1
			fmt.Fprintf(&bad, "%s: %s: No such file or directory\n", cmd, name)
		case f.dir:
			sh.status = 1
			fmt.Fprintf(&bad, "%s: %s: Is a directory\n", cmd, name)
		case !sh.may(f, 4) || !sh.reaches(sh.abs(name)):
			sh.status = 1
			fmt.Fprintf(&bad, "%s: %s: Permission denied\n", cmd, name)
		case out.Len() < shellText:
			out.WriteString(f.data)
		}
	}
	return out.String(), bad.String()
}

func linesOf(text string) []string {
	if text == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

func joined(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// --- The host ---------------------------------------------------------------------------------------------------

func shID(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	flags, names := options(args, "")
	if sh.user != "root" && (len(names) == 0 || names[0] == sh.user) {
		n := "1001"
		if sh.user == sh.p.Admin {
			n = "1000"
		}
		switch {
		case flags['n'] != "":
			return sh.user + "\n", ""
		case flags['u'] != "" || flags['g'] != "" || flags['G'] != "":
			return n + "\n", ""
		}
		return fmt.Sprintf("uid=%[2]s(%[1]s) gid=%[2]s(%[1]s) groups=%[2]s(%[1]s)\n", sh.user, n), ""
	}
	if len(names) > 0 && names[0] != "root" {
		if names[0] == sh.p.Admin {
			return fmt.Sprintf("uid=1000(%[1]s) gid=1000(%[1]s) groups=1000(%[1]s),4(adm),27(sudo)\n", names[0]), ""
		}
		return sh.fail(1, "id: '%s': no such user\n", names[0])
	}
	if flags['u'] != "" || flags['g'] != "" {
		if flags['n'] != "" {
			return "root\n", ""
		}
		return "0\n", ""
	}
	return "uid=0(root) gid=0(root) groups=0(root)\n", ""
}

func shWho1(sh *fakeShell, _ []string, _ string, _ int) (string, string) { return sh.user + "\n", "" }

func shSu(sh *fakeShell, _ []string, _ string, _ int) (string, string) {
	if sh.user != "root" {
		return sh.fail(1, "Password: \nsu: Authentication failure\n")
	}
	return "", ""
}

func shHostname(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	if flags, _ := options(args, ""); flags['I'] != "" || flags['i'] != "" {
		return sh.address() + " \n", ""
	}
	return sh.host + "\n", ""
}

// address is the host's own, near the one the last sign-in came from.
func (sh *fakeShell) address() string { return sh.p.lan(2 + int(sh.p.Seed>>24%240)) }

func shUname(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	flags, _ := options(args, "")
	all := flags['a'] != ""
	if len(flags) == 0 {
		return "Linux\n", ""
	}
	var out []string
	for _, f := range []struct{ flag, text string }{{"s", "Linux"}, {"n", sh.host}, {"r", sh.p.Kernel}, {"v", sh.p.KernelBuild},
		{"m", "x86_64"}, {"p", "x86_64"}, {"i", "x86_64"}, {"o", "GNU/Linux"}} {
		if all || flags[f.flag[0]] != "" {
			out = append(out, f.text)
		}
	}
	return strings.Join(out, " ") + "\n", ""
}

func (sh *fakeShell) load() string {
	f := strings.Fields(sh.fs["/proc/loadavg"].orEmpty())
	if len(f) < 3 {
		return "0.00, 0.01, 0.00"
	}
	return strings.Join(f[:3], ", ")
}

func (f *shellFile) orEmpty() string {
	if f == nil {
		return ""
	}
	return f.data
}

func shUptime(sh *fakeShell, _ []string, _ string, _ int) (string, string) {
	up := sh.p.upSeconds()
	return fmt.Sprintf(" %s up %d days, %2d:%02d,  1 user,  load average: %s\n", time.Now().UTC().Format("15:04:05"),
		up/86400, up/3600%24, up/60%60, sh.load()), ""
}

func shW(sh *fakeShell, _ []string, _ string, _ int) (string, string) {
	head, _ := shUptime(sh, nil, "", 0)
	return head + "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n" +
		fmt.Sprintf("root     pts/0    -                %s    0.00s  0.02s  0.00s w\n", time.Now().UTC().Format("15:04")), ""
}

func shWho(*fakeShell, []string, string, int) (string, string) {
	return "root     pts/0        " + time.Now().UTC().Format("2006-01-02 15:04") + "\n", ""
}

func shLast(sh *fakeShell, _ []string, _ string, _ int) (string, string) {
	at := sh.p.LastLogin
	return fmt.Sprintf("root     pts/0                         %s   still logged in\n%-8s pts/0        %-16s %s - %s  (00:%02d)\n\nwtmp begins %s\n",
		time.Now().UTC().Format("Mon Jan _2 15:04"), sh.p.Admin, sh.p.LoginFrom, at.Format("Mon Jan _2 15:04"),
		at.Add(time.Duration(3+sh.p.Seed%50)*time.Minute).Format("15:04"), 3+sh.p.Seed%50, at.AddDate(0, 0, -at.Day()+1).Format("Mon Jan _2 15:04:05 2006")), ""
}

func shDate(_ *fakeShell, args []string, _ string, _ int) (string, string) {
	now := time.Now().UTC()
	for _, a := range args[1:] {
		if form, ok := strings.CutPrefix(a, "+"); ok {
			return strings.NewReplacer("%s", strconv.FormatInt(now.Unix(), 10), "%F", now.Format("2006-01-02"), "%T", now.Format("15:04:05"),
				"%Y", now.Format("2006"), "%m", now.Format("01"), "%d", now.Format("02"), "%H", now.Format("15"), "%M", now.Format("04"),
				"%S", now.Format("05"), "%y", now.Format("06"), "%%", "%", "%N", fmt.Sprintf("%09d", now.Nanosecond())).Replace(form) + "\n", ""
		}
	}
	return now.Format("Mon Jan _2 15:04:05 UTC 2006") + "\n", ""
}

func shPs(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	p := sh.p
	type proc struct {
		user, cmd string
		pid       int
	}
	list := []proc{{"root", "/sbin/init", 1}, {"root", "[kthreadd]", 2}, {"root", "/lib/systemd/systemd-journald", 300 + p.PIDs[0]%90},
		{"root", "sshd: /usr/sbin/sshd -D [listener]", p.PIDs[0] - 40}, {"root", "nginx: master process /usr/sbin/nginx", p.PIDs[0]},
		{"www-data", "nginx: worker process", p.PIDs[0] + 1}, {"mysql", "/usr/sbin/mysqld", p.PIDs[1]}, {"root", "/usr/sbin/cron -f", p.PIDs[1] + 7},
		{"root", "-bash", p.PIDs[2]}, {"root", strings.Join(args, " "), sh.pid()}}
	sort.Slice(list, func(i, j int) bool { return list[i].pid < list[j].pid })
	long := strings.Join(args[1:], "")
	// The services began with the server, this session's own programs with it.
	when := func(pid int) (start, tty, stat string, seconds int) {
		if pid < p.PIDs[2] {
			return p.LastLogin.AddDate(0, 0, -p.UptimeDays).Format("Jan02"), "?", "Ss", pid % 50
		}
		if stat = "Ss"; pid > p.PIDs[2] {
			stat = "R+"
		}
		return sh.began.UTC().Format("15:04"), "pts/0", stat, 0
	}
	var b strings.Builder
	switch {
	case strings.Contains(long, "u") && strings.Contains(long, "a"):
		b.WriteString("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n")
		for i, x := range list {
			start, tty, stat, seconds := when(x.pid)
			fmt.Fprintf(&b, "%-8s %7d  0.%d  0.%d %6d %5d %-8s %-4s %s   0:%02d %s\n", x.user, x.pid, i%3, 1+i%9, 9000+x.pid*7%90000, 3000+x.pid%9000, tty, stat, start, seconds, x.cmd)
		}
	case strings.Contains(long, "e") || strings.Contains(long, "A"):
		b.WriteString("UID          PID    PPID  C STIME TTY          TIME CMD\n")
		for _, x := range list {
			start, tty, _, seconds := when(x.pid)
			parent := 1
			if x.pid == 1 || x.pid == 2 {
				parent = 0
			} else if x.pid > p.PIDs[2] {
				parent = p.PIDs[2]
			}
			fmt.Fprintf(&b, "%-8s %7d %7d  0 %s %-8s 00:00:%02d %s\n", x.user, x.pid, parent, start, tty, seconds, x.cmd)
		}
	default:
		fmt.Fprintf(&b, "    PID TTY          TIME CMD\n%7d pts/0    00:00:00 bash\n%7d pts/0    00:00:00 ps\n", p.PIDs[2], sh.pid())
	}
	return b.String(), ""
}

func shNproc(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	if args[0] == "getconf" && (len(args) < 2 || !strings.Contains(args[1], "NPROCESSORS")) {
		if len(args) > 1 && args[1] == "LONG_BIT" {
			return "64\n", ""
		}
		return "\n", ""
	}
	return strconv.Itoa(sh.p.cores()) + "\n", ""
}

func shFree(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	flags, _ := options(args, "")
	m := sh.p.memoryAt(time.Now())
	show := func(v int) string {
		switch {
		case flags['h'] != "":
			if v >= 1<<20 {
				return fmt.Sprintf("%.1fGi", float64(v)/(1<<20))
			}
			return fmt.Sprintf("%dMi", v>>10)
		case flags['m'] != "":
			return strconv.Itoa(v >> 10)
		case flags['g'] != "":
			return strconv.Itoa(v >> 20)
		}
		return strconv.Itoa(v)
	}
	return fmt.Sprintf("               total        used        free      shared  buff/cache   available\nMem:    %12s%12s%12s%12s%12s%12s\nSwap:   %12s%12s%12s\n",
		show(m.total), show(m.used), show(m.free), show(m.shared), show(m.buffers+m.cached), show(m.available), show(0), show(0), show(0)), ""
}

func shDf(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	flags, _ := options(args, "t")
	d := sh.p.stream("disk")
	size := []int{40, 80, 120, 250, 500}[d.n(5)] * 1024 * 1024 * 97 / 100
	used := size * (18 + d.n(60)) / 100
	unit, show := "1K-blocks", strconv.Itoa
	if flags['h'] != "" {
		unit, show = "Size", func(v int) string {
			if v >= 10<<20 {
				return fmt.Sprintf("%dG", v>>20)
			} else if v >= 1<<20 {
				return fmt.Sprintf("%.1fG", float64(v)/(1<<20))
			}
			return fmt.Sprintf("%dM", v>>10)
		}
	}
	tmp := sh.p.memoryKB()
	var b strings.Builder
	fmt.Fprintf(&b, "Filesystem     %9s %9s %9s Use%% Mounted on\n", unit, "Used", map[bool]string{true: "Avail", false: "Available"}[flags['h'] != ""])
	for _, m := range []struct {
		dev        string
		size, used int
		at         string
	}{{"tmpfs", tmp / 10, 1200 + d.n(900), "/run"}, {"/dev/sda1", size, used, "/"}, {"tmpfs", tmp / 2, 0, "/dev/shm"}} {
		fmt.Fprintf(&b, "%-14s %9s %9s %9s %3d%% %s\n", m.dev, show(m.size), show(m.used), show(m.size-m.used), (m.used*100+m.size-1)/m.size, m.at)
	}
	return b.String(), ""
}

func shLscpu(sh *fakeShell, _ []string, _ string, _ int) (string, string) {
	vendor := "GenuineIntel"
	if strings.HasPrefix(sh.p.CPU, "AMD") {
		vendor = "AuthenticAMD"
	}
	return fmt.Sprintf("Architecture:            x86_64\n  CPU op-mode(s):        32-bit, 64-bit\n  Byte Order:            Little Endian\nCPU(s):                  %[1]d\n"+
		"  On-line CPU(s) list:   0-%[2]d\nVendor ID:               %[3]s\n  Model name:            %[4]s\n    Thread(s) per core:  1\n    Core(s) per socket:  %[1]d\n    Socket(s):           1\n"+
		"Virtualization features: \n  Hypervisor vendor:     KVM\n  Virtualization type:   full\n", sh.p.cores(), sh.p.cores()-1, vendor, sh.p.CPU), ""
}

func shMount(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	if len(args) > 1 {
		return "", ""
	}
	var b strings.Builder
	for _, l := range linesOf(sh.fs["/proc/mounts"].orEmpty()) {
		if f := strings.Fields(l); len(f) > 3 {
			fmt.Fprintf(&b, "%s on %s type %s (%s)\n", f[0], f[1], f[2], f[3])
		}
	}
	return b.String(), ""
}

func (sh *fakeShell) mac() string {
	h := sh.p.stream("mac").hex(3)
	return "52:54:00:" + h[:2] + ":" + h[2:4] + ":" + h[4:]
}

func shIP(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	what := "a"
	for _, a := range args[1:] {
		if !strings.HasPrefix(a, "-") {
			what = a
			break
		}
	}
	if strings.HasPrefix("route", what) {
		return fmt.Sprintf("%s0/24 dev eth0 proto kernel scope link src %s \n", strings.TrimSuffix(sh.p.lan(0), "0"), sh.address()), ""
	}
	if strings.HasPrefix("neighbor", what) || strings.HasPrefix("neighbour", what) {
		return sh.p.lan(1) + " dev eth0 lladdr 52:54:00:" + sh.mac()[9:] + " STALE\n", ""
	}
	return fmt.Sprintf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"+
		"    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"+
		"    link/ether %s brd ff:ff:ff:ff:ff:ff\n    inet %s/24 brd %s scope global eth0\n       valid_lft forever preferred_lft forever\n", sh.mac(), sh.address(), sh.p.lan(255)), ""
}

func shIfconfig(sh *fakeShell, _ []string, _ string, _ int) (string, string) {
	d := sh.p.stream("traffic")
	rx, tx := 1000000+d.n(90000000), 900000+d.n(50000000)
	return fmt.Sprintf("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet %s  netmask 255.255.255.0  broadcast %s\n        ether %s  txqueuelen 1000  (Ethernet)\n"+
		"        RX packets %d  bytes %d (%.1f GB)\n        TX packets %d  bytes %d (%.1f GB)\n\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n        loop  txqueuelen 1000  (Local Loopback)\n\n",
		sh.address(), sh.p.lan(255), sh.mac(), rx, rx*611, float64(rx)*611/1e9, tx, tx*402, float64(tx)*402/1e9), ""
}

func shSockets(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	p := sh.p
	var b strings.Builder
	if args[0] == "ss" {
		b.WriteString("Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n")
	} else {
		b.WriteString("Active Internet connections (only servers)\nProto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	}
	for _, x := range []struct {
		at, name string
		pid      int
	}{{"0.0.0.0:22", "sshd", p.PIDs[0] - 40}, {"0.0.0.0:23", "inetd", p.PIDs[0] - 21}, {"0.0.0.0:80", "nginx", p.PIDs[0]}, {"127.0.0.1:3306", "mysqld", p.PIDs[1]}} {
		if args[0] == "ss" {
			fmt.Fprintf(&b, "tcp   LISTEN 0      %-6d %18s       0.0.0.0:*     users:((\"%s\",pid=%d,fd=3))\n", 128, x.at, x.name, x.pid)
		} else {
			fmt.Fprintf(&b, "tcp        0      0 %-23s 0.0.0.0:*               LISTEN      %d/%s\n", x.at, x.pid, x.name)
		}
	}
	return b.String(), ""
}

func shRelease(sh *fakeShell, _ []string, _ string, _ int) (string, string) {
	if sh.p.OSID == "rocky" {
		return sh.fail(127, "bash: lsb_release: command not found\n")
	}
	id := map[string]string{"ubuntu": "Ubuntu", "debian": "Debian"}[sh.p.OSID]
	return fmt.Sprintf("Distributor ID:\t%s\nDescription:\t%s\nRelease:\t%s\n", id, sh.p.OS, sh.p.OSVersion), ""
}

// --- Files ------------------------------------------------------------------------------------------------------

func shCd(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	to := sh.home()
	if len(args) > 1 && args[1] != "-" {
		to = sh.abs(args[1])
	}
	f := sh.fs[to]
	if f == nil {
		return sh.fail(1, "bash: cd: %s: No such file or directory\n", args[1])
	}
	if !f.dir {
		return sh.fail(1, "bash: cd: %s: Not a directory\n", args[1])
	}
	if !sh.may(f, 1) || !sh.reaches(to) {
		return sh.fail(1, "bash: cd: %s: Permission denied\n", args[1])
	}
	sh.cwd = to
	return "", ""
}

func shLs(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	flags, names := options(args, "")
	if len(names) == 0 {
		names = []string{"."}
	}
	var out, bad strings.Builder
	long := flags['l'] != ""
	show := func(list []string, at func(string) *shellFile) {
		if !long {
			if len(list) > 0 {
				sep := "  "
				if flags['1'] != "" {
					sep = "\n"
				}
				out.WriteString(strings.Join(list, sep) + "\n")
			}
			return
		}
		for _, n := range list {
			if f := at(n); f != nil {
				links := 1
				if f.dir {
					links = 2
				}
				out.WriteString(f.listing(n, links))
			}
		}
	}
	var files []string
	for _, n := range names {
		if f := sh.fs[sh.abs(n)]; f == nil {
			sh.status = 2
			fmt.Fprintf(&bad, "ls: cannot access '%s': No such file or directory\n", n)
		} else if !f.dir || flags['d'] != "" {
			files = append(files, n)
		}
	}
	show(files, func(n string) *shellFile { return sh.fs[sh.abs(n)] })
	for _, n := range names {
		dir := sh.abs(n)
		if f := sh.fs[dir]; f == nil || !f.dir || flags['d'] != "" {
			continue
		} else if !sh.may(f, 4) || !sh.reaches(dir) {
			sh.status = 2
			bad.WriteString("ls: cannot open directory '" + n + "': Permission denied\n")
			continue
		}
		if len(names) > 1 {
			if out.Len() > 0 {
				out.WriteByte('\n')
			}
			out.WriteString(n + ":\n")
		}
		var list []string
		blocks := 0
		for _, e := range sh.names(dir) {
			if e[0] != '.' || flags['a'] != "" || flags['A'] != "" {
				list = append(list, e)
				blocks += (sh.fs[path.Join(dir, e)].length() + 4095) / 4096 * 4
			}
		}
		if flags['a'] != "" {
			list = append([]string{".", ".."}, list...)
			blocks += 8
		}
		if long {
			fmt.Fprintf(&out, "total %d\n", blocks)
		}
		show(list, func(n string) *shellFile { return sh.fs[path.Join(dir, n)] })
	}
	return out.String(), bad.String()
}

func shCat(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	_, names := options(args, "")
	return sh.texts(args[0], names, stdin)
}

func shTac(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	text, bad := shCat(sh, args, stdin, 0)
	lines := linesOf(text)
	slices.Reverse(lines)
	return joined(lines), bad
}

func (sh *fakeShell) each(cmd, doing string, names []string, do func(string) string) string {
	var bad strings.Builder
	for _, n := range names {
		if err := do(sh.abs(n)); err != "" {
			sh.status = 1
			fmt.Fprintf(&bad, "%s: %s '%s': %s\n", cmd, doing, n, err)
		}
	}
	return bad.String()
}

func shTouch(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	_, names := options(args, "dtr")
	return "", sh.each("touch", "cannot touch", names, func(at string) string {
		if sh.fs[at] != nil {
			return ""
		}
		return sh.write(at, "", true)
	})
}

func shMkdir(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	flags, names := options(args, "m")
	return "", sh.each("mkdir", "cannot create directory", names, func(at string) string {
		if flags['p'] == "" {
			return sh.mkdir(at)
		}
		for i := 1; i <= len(at); i++ {
			if i == len(at) || at[i] == '/' {
				if err := sh.mkdir(at[:i]); err != "" && err != "File exists" {
					return err
				}
			}
		}
		return ""
	})
}

func shRm(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	flags, names := options(args, "")
	deep := flags['r'] != "" || flags['R'] != "" || args[0] == "rmdir"
	return "", sh.each(args[0], "cannot remove", names, func(at string) string {
		switch f := sh.fs[at]; {
		case f == nil && flags['f'] == "":
			return "No such file or directory"
		case f != nil && f.dir && !deep:
			return "Is a directory"
		}
		sh.remove(at)
		return ""
	})
}

func shCp(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	_, names := options(args, "")
	if len(names) < 2 {
		return sh.fail(1, "%s: missing file operand\n", args[0])
	}
	to := sh.abs(names[len(names)-1])
	return "", sh.each(args[0], "cannot stat", names[:len(names)-1], func(at string) string {
		f := sh.fs[at]
		if f == nil {
			return "No such file or directory"
		}
		if f.dir {
			return ""
		}
		into := to
		if d := sh.fs[to]; d != nil && d.dir {
			into = path.Join(to, path.Base(at))
		}
		if err := sh.write(into, f.data, false); err != "" {
			return err
		}
		sh.fs[into].mode, sh.fs[into].size, sh.fs[into].program = f.mode, f.size, f.program
		if args[0] == "mv" {
			sh.remove(at)
		}
		return ""
	})
}

func shChmod(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	if len(args) < 3 {
		return sh.fail(1, "chmod: missing operand\n")
	}
	how, names := args[1], args[2:]
	if strings.HasPrefix(how, "-") && len(args) > 3 && how != "-x" {
		how, names = args[2], args[3:]
	}
	return "", sh.each("chmod", "cannot access", names, func(at string) string {
		f := sh.fs[at]
		if f == nil {
			return "No such file or directory"
		}
		one := *f
		if v, err := strconv.ParseInt(how, 8, 32); err == nil {
			one.mode = int(v) & 0o7777
		} else if strings.Contains(how, "+") && strings.Contains(how, "x") {
			one.mode |= 0o111
		} else if strings.Contains(how, "-") && strings.Contains(how, "x") {
			one.mode &^= 0o111
		}
		sh.fs[at], sh.changed = &one, true
		return ""
	})
}

func shTee(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	flags, names := options(args, "")
	return stdin, sh.each("tee", "cannot open", names, func(at string) string { return sh.write(at, stdin, flags['a'] != "") })
}

func shDd(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	data, size, count, to := stdin, 512, 1<<20, ""
	for _, a := range args[1:] {
		name, value, _ := strings.Cut(a, "=")
		switch name {
		case "if":
			f := sh.fs[sh.abs(value)]
			if value == "/dev/zero" || value == "/dev/urandom" {
				data = ""
			} else if f == nil {
				return sh.fail(1, "dd: failed to open '%s': No such file or directory\n", value)
			} else {
				data = f.data
			}
		case "of":
			to = value
		case "bs":
			if n, _ := strconv.Atoi(strings.TrimRight(value, "kKmMgGB")); n > 0 && n < 1<<20 {
				size = n
			}
		case "count":
			if n, _ := strconv.Atoi(value); n > 0 && n < 1<<20 {
				count = n
			}
		}
	}
	data = clip(data, min(size*min(count, 1<<10), shellText))
	whole, part := len(data)/size, 0
	if len(data)%size > 0 {
		part = 1
	}
	said := fmt.Sprintf("%[1]d+%[2]d records in\n%[1]d+%[2]d records out\n%[3]d bytes copied, 0.000%[4]d s, %[5]d.%[6]d kB/s\n", whole, part, len(data), 100+sh.p.Seed%800, 100+sh.p.Seed%900, sh.p.Seed%10)
	if to != "" {
		if err := sh.write(sh.abs(to), data, false); err != "" {
			return sh.fail(1, "dd: failed to open '%s': %s\n", to, err)
		}
		return "", said
	}
	return data, said
}

func shStat(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	_, names := options(args, "c")
	var out strings.Builder
	bad := sh.each("stat", "cannot statx", names, func(at string) string {
		f := sh.fs[at]
		if f == nil {
			return "No such file or directory"
		}
		fmt.Fprintf(&out, "  File: %s\n  Size: %d\t\tBlocks: %d\t\tIO Block: 4096\nAccess: (%04o)\tUid: (    0/%8s)\nModify: %s +0000\n",
			at, f.length(), (f.length()+4095)/4096*8, f.mode, f.owner, f.at.Format("2006-01-02 15:04:05.000000000"))
		return ""
	})
	return out.String(), bad
}

func shFile(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	var out strings.Builder
	_, names := options(args, "")
	for _, n := range names {
		what := "ASCII text"
		switch f := sh.fs[sh.abs(n)]; {
		case f == nil:
			what = "cannot open `" + n + "' (No such file or directory)"
		case f.dir:
			what = "directory"
		case strings.HasPrefix(f.data, "\x7fELF"):
			what = "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, stripped"
		case strings.HasPrefix(f.data, "#!"):
			what = "Bourne-Again shell script, ASCII text executable"
		case f.length() == 0:
			what = "empty"
		}
		out.WriteString(n + ": " + what + "\n")
	}
	return out.String(), ""
}

func shDu(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	_, names := options(args, "d")
	if len(names) == 0 {
		names = []string{"."}
	}
	var out strings.Builder
	for _, n := range names {
		total := 4
		for at, f := range sh.fs {
			if strings.HasPrefix(at, sh.abs(n)) {
				total += (f.length() + 4095) / 4096 * 4
			}
		}
		fmt.Fprintf(&out, "%d\t%s\n", total, n)
	}
	return out.String(), ""
}

func shReadlink(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	if _, names := options(args, ""); len(names) > 0 {
		return sh.abs(names[0]) + "\n", ""
	}
	return "", ""
}

func shBasename(_ *fakeShell, args []string, _ string, _ int) (string, string) {
	if len(args) < 2 {
		return "", args[0] + ": missing operand\n"
	}
	if args[0] == "dirname" {
		return path.Dir(args[1]) + "\n", ""
	}
	return path.Base(args[1]) + "\n", ""
}

func shMktemp(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	at := "/tmp/tmp." + (&draw{state: sha256.Sum256([]byte(time.Now().String()))}).id(10)
	if flags, _ := options(args, ""); flags['d'] != "" {
		sh.mkdir(at)
	} else {
		sh.write(at, "", false)
	}
	return at + "\n", ""
}

func shSums(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	sum := func(text string) string {
		if args[0] == "md5sum" {
			return fmt.Sprintf("%x", md5.Sum([]byte(text))) // #nosec G401 -- what md5sum prints
		}
		return fmt.Sprintf("%x", sha256.Sum256([]byte(text)))
	}
	_, names := options(args, "")
	if len(names) == 0 {
		return sum(stdin) + "  -\n", ""
	}
	var out strings.Builder
	var bad string
	for _, n := range names {
		text, err := sh.texts(args[0], []string{n}, "")
		if bad += err; err == "" {
			out.WriteString(sum(text) + "  " + n + "\n")
		}
	}
	return out.String(), bad
}

// --- Text -------------------------------------------------------------------------------------------------------

// unescape reads the escapes of echo -e and printf.
func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		number := func(from, base, digits int) {
			j := from
			for j < len(s) && j < from+digits && strings.IndexByte("0123456789abcdefABCDEF"[:map[int]int{8: 8, 16: 22}[base]], s[j]) >= 0 {
				j++
			}
			v, _ := strconv.ParseUint(s[from:j], base, 16)
			b.WriteByte(byte(v))
			i = j - 1
		}
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'a', 'b', 'f', 'v':
		case 'e':
			b.WriteByte(27)
		case 'c':
			return b.String()
		case '\\':
			b.WriteByte('\\')
		case 'x':
			number(i+1, 16, 2)
		case '0':
			number(i+1, 8, 3)
		case '1', '2', '3', '4', '5', '6', '7':
			number(i, 8, 3)
		default:
			b.WriteString(s[i-1 : i+1])
		}
	}
	return b.String()
}

func shEcho(_ *fakeShell, args []string, _ string, _ int) (string, string) {
	end, escapes, rest := "\n", false, args[1:]
	for len(rest) > 0 && regexp.MustCompile(`^-[neE]+$`).MatchString(rest[0]) {
		if strings.Contains(rest[0], "n") {
			end = ""
		}
		escapes = escapes || strings.Contains(rest[0], "e")
		rest = rest[1:]
	}
	text := strings.Join(rest, " ")
	if escapes {
		text = unescape(text)
	}
	return text + end, ""
}

func shPrintf(_ *fakeShell, args []string, _ string, _ int) (string, string) {
	if len(args) < 2 {
		return "", "printf: usage: printf [-v var] format [arguments]\n"
	}
	out, rest := unescape(args[1]), args[2:]
	for strings.Contains(out, "%") && len(rest) > 0 {
		i := strings.IndexByte(out, '%')
		if i+1 >= len(out) || strings.IndexByte("sdqbci", out[i+1]) < 0 {
			break
		}
		out = out[:i] + rest[0] + out[i+2:]
		rest = rest[1:]
	}
	return out, ""
}

func shGrep(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	flags, rest := options(args, "eABCm")
	pattern, has := flags['e']
	if !has {
		if len(rest) == 0 {
			return sh.fail(2, "Usage: grep [OPTION]... PATTERNS [FILE]...\n")
		}
		pattern, rest = rest[0], rest[1:]
	}
	if args[0] == "fgrep" || flags['F'] != "" {
		pattern = regexp.QuoteMeta(pattern)
	} else if args[0] != "egrep" && flags['E'] == "" && flags['P'] == "" { // A basic expression has \| where Go has |.
		pattern = strings.NewReplacer(`\|`, "|", `\(`, "(", `\)`, ")", `\+`, "+", `\?`, "?", "|", `\|`, "(", `\(`, ")", `\)`, "+", `\+`, "?", `\?`).Replace(pattern)
	}
	if flags['w'] != "" {
		pattern = `\b(?:` + pattern + `)\b`
	}
	if flags['i'] != "" {
		pattern = "(?i)" + pattern
	}
	re, err := regexp.Compile(clip(pattern, 1000))
	if err != nil {
		re = regexp.MustCompile(regexp.QuoteMeta(clip(pattern, 1000)))
	}
	if flags['r'] != "" || flags['R'] != "" {
		var files []string
		for _, n := range rest {
			for at, f := range sh.fs {
				if strings.HasPrefix(at, sh.abs(n)) && !f.dir && !f.program {
					files = append(files, at)
				}
			}
		}
		slices.Sort(files)
		rest = files
	}
	var out []string
	bad := ""
	sources := rest
	if len(rest) == 0 {
		sources = []string{"-"}
	}
	found := 0
	for _, n := range sources {
		text, err := sh.texts("grep", []string{n}, stdin)
		if bad += err; err != "" && flags['s'] != "" {
			bad = ""
		}
		before, here := "", 0
		if len(sources) > 1 && flags['h'] == "" {
			before = n + ":"
		}
		for i, l := range linesOf(text) {
			if re.MatchString(l) == (flags['v'] != "") {
				continue
			}
			here++
			number := ""
			if flags['n'] != "" {
				number = strconv.Itoa(i+1) + ":"
			}
			if flags['o'] != "" {
				for _, m := range re.FindAllString(l, 100) {
					out = append(out, before+number+m)
				}
			} else if flags['c'] == "" && flags['l'] == "" {
				out = append(out, before+number+l)
			}
		}
		if found += here; flags['c'] != "" {
			out = append(out, before+strconv.Itoa(here))
		} else if flags['l'] != "" && here > 0 {
			out = append(out, n)
		}
	}
	if found == 0 {
		sh.status = 1
	} else {
		sh.status = 0
	}
	if flags['q'] != "" {
		return "", ""
	}
	return joined(out), bad
}

func shHead(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	args = slices.Clone(args)
	for i, a := range args[1:] { // head -5
		if _, err := strconv.Atoi(strings.TrimPrefix(a, "-")); err == nil && strings.HasPrefix(a, "-") {
			args[i+1] = "-n" + a[1:]
		}
	}
	flags, names := options(args, "nc")
	text, bad := sh.texts(args[0], names, stdin)
	if v, ok := flags['c']; ok {
		n, _ := strconv.Atoi(strings.TrimLeft(v, "+-"))
		n = min(max(n, 0), len(text))
		if args[0] == "tail" {
			return text[len(text)-n:], bad
		}
		return text[:n], bad
	}
	n := 10
	if v, ok := flags['n']; ok {
		n, _ = strconv.Atoi(strings.TrimLeft(v, "+-"))
		n = max(n, 0)
	}
	lines := linesOf(text)
	switch {
	case args[0] == "tail" && strings.HasPrefix(flags['n'], "+"):
		lines = lines[min(max(n-1, 0), len(lines)):]
	case args[0] == "tail":
		lines = lines[max(len(lines)-n, 0):]
	default:
		lines = lines[:min(n, len(lines))]
	}
	return joined(lines), bad
}

func shWc(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	flags, names := options(args, "")
	text, bad := sh.texts("wc", names, stdin)
	all := len(flags) == 0
	var out []string
	for _, c := range []struct {
		flag byte
		n    int
	}{{'l', strings.Count(text, "\n")}, {'w', len(strings.Fields(text))}, {'c', len(text)}} {
		if all || flags[c.flag] != "" || c.flag == 'c' && flags['m'] != "" {
			out = append(out, strconv.Itoa(c.n))
		}
	}
	line := strings.Join(out, " ")
	if len(out) > 1 {
		line = "      " + strings.Join(out, "      ")
	}
	if len(names) > 0 {
		line += " " + names[0]
	}
	return line + "\n", bad
}

func shSort(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	flags, names := options(args, "kt")
	text, bad := sh.texts("sort", names, stdin)
	lines := linesOf(text)
	number := func(s string) float64 {
		v, _ := strconv.ParseFloat(regexp.MustCompile(`^\s*-?[0-9.]*`).FindString(s), 64)
		return v
	}
	sort.SliceStable(lines, func(i, j int) bool {
		if flags['n'] != "" || flags['h'] != "" {
			return number(lines[i]) < number(lines[j])
		}
		return lines[i] < lines[j]
	})
	if flags['u'] != "" {
		lines = slices.Compact(lines)
	}
	if flags['r'] != "" {
		slices.Reverse(lines)
	}
	return joined(lines), bad
}

func shUniq(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	flags, names := options(args, "")
	text, bad := sh.texts("uniq", names, stdin)
	var out []string
	lines := linesOf(text)
	for i := 0; i < len(lines); {
		n := 1
		for i+n < len(lines) && lines[i+n] == lines[i] {
			n++
		}
		if flags['c'] != "" {
			out = append(out, fmt.Sprintf("%7d %s", n, lines[i]))
		} else {
			out = append(out, lines[i])
		}
		i += n
	}
	return joined(out), bad
}

// ranges reads 1,3-5 and 2-.
func ranges(spec string, n int) (out []int) {
	for _, r := range strings.Split(spec, ",") {
		from, to, many := strings.Cut(r, "-")
		a, _ := strconv.Atoi(from)
		b, err := strconv.Atoi(to)
		if !many {
			b = a
		} else if err != nil {
			b = n
		}
		for i := max(a, 1); i <= min(b, n); i++ {
			out = append(out, i-1)
		}
	}
	return
}

func shCut(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	flags, names := options(args, "dfcb")
	text, bad := sh.texts("cut", names, stdin)
	by := flags['d']
	if by == "" {
		by = "\t"
	}
	var out []string
	for _, l := range linesOf(text) {
		if spec := flags['c'] + flags['b']; spec != "" {
			var b strings.Builder
			for _, i := range ranges(spec, len(l)) {
				b.WriteByte(l[i])
			}
			out = append(out, b.String())
			continue
		}
		fields := strings.Split(l, by)
		if len(fields) == 1 {
			out = append(out, l)
			continue
		}
		var kept []string
		for _, i := range ranges(flags['f'], len(fields)) {
			kept = append(kept, fields[i])
		}
		out = append(out, strings.Join(kept, by))
	}
	return joined(out), bad
}

func charset(spec string) []byte {
	spec = strings.NewReplacer("[:upper:]", "A-Z", "[:lower:]", "a-z", "[:digit:]", "0-9", "[:space:]", " \t\n\r").Replace(unescape(spec))
	var out []byte
	for i := 0; i < len(spec) && len(out) < 1024; i++ {
		if i+2 < len(spec) && spec[i+1] == '-' && spec[i] <= spec[i+2] {
			for c := int(spec[i]); c <= int(spec[i+2]); c++ {
				out = append(out, byte(c))
			}
			i += 2
			continue
		}
		out = append(out, spec[i])
	}
	return out
}

func shTr(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	flags, sets := options(args, "")
	if len(sets) == 0 {
		return sh.fail(1, "tr: missing operand\n")
	}
	from := charset(sets[0])
	var to []byte
	if len(sets) > 1 {
		to = charset(sets[1])
	}
	var b strings.Builder
	last := -1
	for i := 0; i < len(stdin); i++ {
		c := stdin[i]
		at := slices.Index(from, c)
		if flags['c'] != "" {
			if at = -1; !slices.Contains(from, c) {
				at = 0
			}
		}
		if at >= 0 && flags['d'] != "" {
			continue
		}
		if at >= 0 && len(to) > 0 {
			c = to[min(at, len(to)-1)]
		}
		if flags['s'] != "" && at >= 0 && int(c) == last {
			continue
		}
		last = int(c)
		b.WriteByte(c)
	}
	return b.String(), ""
}

var awkPrint = regexp.MustCompile(`^\s*(?:/([^/]*)/|NR==(\d+))?\s*\{\s*print\s*([^}]*?);?\s*\}\s*$`)

func shAwk(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	flags, rest := options(args, "Fv")
	if len(rest) == 0 {
		return sh.fail(2, "usage: awk [-F fs][-v var=value][prog | -f progfile][file ...]\n")
	}
	m := awkPrint.FindStringSubmatch(rest[0])
	text, bad := sh.texts("awk", rest[1:], stdin)
	if m == nil {
		return "", bad
	}
	only, err := regexp.Compile(clip(m[1], 500))
	if err != nil {
		return "", bad
	}
	number, _ := strconv.Atoi(m[2])
	var out []string
	for nr, l := range linesOf(text) {
		if !only.MatchString(l) || number > 0 && nr+1 != number {
			continue
		}
		fields := strings.Fields(l)
		if by := flags['F']; by != "" {
			fields = strings.Split(l, unescape(by))
		}
		if m[3] == "" || m[3] == "$0" {
			out = append(out, l)
			continue
		}
		var line strings.Builder
		for i, group := range strings.Split(m[3], ",") {
			if i > 0 {
				line.WriteByte(' ')
			}
			for _, t := range regexp.MustCompile(`"[^"]*"|\$NF|\$\d+|NR|NF`).FindAllString(group, 50) {
				switch {
				case t[0] == '"':
					line.WriteString(unescape(strings.Trim(t, `"`)))
				case t == "NR":
					line.WriteString(strconv.Itoa(nr + 1))
				case t == "NF":
					line.WriteString(strconv.Itoa(len(fields)))
				case t == "$0":
					line.WriteString(l)
				default:
					n := len(fields)
					if t != "$NF" {
						n, _ = strconv.Atoi(t[1:])
					}
					if n >= 1 && n <= len(fields) {
						line.WriteString(fields[n-1])
					}
				}
			}
		}
		out = append(out, line.String())
	}
	return joined(out), bad
}

func shSed(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	flags, rest := options(args, "e")
	script, has := flags['e']
	if !has {
		if len(rest) == 0 {
			return sh.fail(1, "Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n")
		}
		script, rest = rest[0], rest[1:]
	}
	text, bad := sh.texts("sed", rest, stdin)
	if len(script) > 3 && script[0] == 's' {
		if parts := strings.Split(script[2:], script[1:2]); len(parts) == 3 {
			if re, err := regexp.Compile(clip(parts[0], 500)); err == nil {
				lines := linesOf(text)
				for i, l := range lines {
					if strings.Contains(parts[2], "g") {
						lines[i] = re.ReplaceAllLiteralString(l, parts[1])
					} else if at := re.FindStringIndex(l); at != nil {
						lines[i] = l[:at[0]] + parts[1] + l[at[1]:]
					}
				}
				text = joined(lines)
			}
		}
	}
	if flags['i'] != "" {
		for _, n := range rest {
			sh.write(sh.abs(n), text, false)
		}
		return "", bad
	}
	return text, bad
}

func shXargs(sh *fakeShell, args []string, stdin string, depth int) (string, string) {
	rest := args[1:]
	for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
		if len(rest[0]) == 2 && strings.ContainsAny(rest[0], "nPIL") && len(rest) > 1 {
			rest = rest[1:]
		}
		rest = rest[1:]
	}
	if len(rest) == 0 {
		rest = []string{"echo"}
	}
	if depth >= shellDepth {
		return "", ""
	}
	out, bad, _ := sh.start(append(slices.Clone(rest), strings.Fields(stdin)...), "", depth+1)
	return out, bad
}

func shSeq(_ *fakeShell, args []string, _ string, _ int) (string, string) {
	from, to := 1, 0
	switch len(args) {
	case 2:
		to, _ = strconv.Atoi(args[1])
	case 3:
		from, _ = strconv.Atoi(args[1])
		to, _ = strconv.Atoi(args[2])
	}
	var b strings.Builder
	for i := from; i <= to && b.Len() < 8000; i++ {
		b.WriteString(strconv.Itoa(i) + "\n")
	}
	return b.String(), ""
}

func shBase64(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	flags, names := options(args, "w")
	text, bad := sh.texts("base64", names, stdin)
	if flags['d'] != "" || slices.Contains(args, "--decode") {
		out, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
		if err != nil {
			sh.status = 1
			bad += "base64: invalid input\n"
		}
		return string(out), bad
	}
	return base64.StdEncoding.EncodeToString([]byte(text)) + "\n", bad
}

// --- The network, which is not there ----------------------------------------------------------------------------

// remote says what a client says of a host it cannot reach: a name does not
// resolve, an address has no route.
func (sh *fakeShell) seen(scheme, target string) (host, port string) {
	u := strings.Trim(target, "\"'`")
	if !strings.Contains(u, "://") {
		u = scheme + "://" + strings.TrimLeft(u, "/")
	}
	sh.s.url(u)
	scheme, rest, _ := strings.Cut(u, "://")
	host, _, _ = strings.Cut(rest, "/")
	if _, after, ok := strings.Cut(host, "@"); ok {
		host = after
	}
	port = map[string]string{"https": "443", "ftp": "21", "tftp": "69"}[scheme]
	if port == "" {
		port = "80"
	}
	if h, p, ok := strings.Cut(host, ":"); ok {
		host, port = h, p
	}
	return host, port
}

// target is the first argument that is one: an address with or without its
// scheme.
func fetched(args []string, valued string) string {
	_, rest := options(args, valued)
	for _, a := range rest {
		if strings.Contains(a, "://") {
			return a
		}
	}
	if len(rest) > 0 && strings.ContainsAny(rest[0], ".:") {
		return rest[0]
	}
	return ""
}

func shWget(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	flags, _ := options(args, "OoPUTtwQeiBl")
	to := fetched(args, "OoPUTtwQeiBl")
	if to == "" {
		return sh.fail(1, "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n")
	}
	host, port := sh.seen("http", to)
	sh.status = 4
	if flags['q'] != "" {
		return "", ""
	}
	if !strings.Contains(to, "://") {
		to = "http://" + to
	}
	head := "--" + time.Now().UTC().Format("2006-01-02 15:04:05") + "--  " + to + "\n"
	if net.ParseIP(host) == nil {
		return "", head + "Resolving " + host + " (" + host + ")... failed: Temporary failure in name resolution.\nwget: unable to resolve host address '" + host + "'\n"
	}
	return "", head + "Connecting to " + host + ":" + port + "... failed: Network is unreachable.\n"
}

func shCurl(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	const valued = "oHAxuUdXmebcTFKrCyYwDEtz"
	flags, _ := options(args, valued)
	to := fetched(args, valued)
	if to == "" {
		return sh.fail(2, "curl: try 'curl --help' or 'curl --manual' for more information\n")
	}
	host, port := sh.seen("http", to)
	quietly := flags['s'] != "" && flags['S'] == ""
	if net.ParseIP(host) == nil {
		sh.status = 6
		if quietly {
			return "", ""
		}
		return "", "curl: (6) Could not resolve host: " + host + "\n"
	}
	sh.status = 7
	if quietly {
		return "", ""
	}
	return "", "curl: (7) Failed to connect to " + host + " port " + port + ": Network is unreachable\n"
}

func shTftp(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	flags, rest := options(args, "rlbc")
	if len(rest) == 0 {
		return "", ""
	}
	name := flags['r']
	if i := slices.Index(args, "get"); name == "" && i > 0 && i+1 < len(args) {
		name = args[i+1]
	}
	sh.seen("tftp", rest[0]+"/"+name)
	return sh.fail(1, "tftp: sendto: Network is unreachable\n")
}

func shFtpget(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	_, rest := options(args, "upP")
	if len(rest) == 0 {
		return sh.fail(1, "Usage: ftpget [OPTIONS] HOST [LOCAL_FILE] REMOTE_FILE\n")
	}
	host, _ := sh.seen("ftp", rest[0]+"/"+rest[len(rest)-1])
	return sh.fail(1, "ftpget: can't connect to remote host (%s): Network is unreachable\n", host)
}

// shReach are clients of other servers; the command itself is the record.
func shReach(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	flags, rest := options(args, "pPhuiloLRDFbceqwW")
	host, port := "", map[string]string{"ssh": "22", "scp": "22", "telnet": "23", "ftp": "21", "mysql": "3306"}[args[0]]
	if len(rest) > 0 {
		host = rest[0]
	}
	if args[0] == "scp" {
		for _, r := range rest {
			if h, _, ok := strings.Cut(r, ":"); ok {
				host = h
			}
		}
	}
	if _, after, ok := strings.Cut(host, "@"); ok {
		host = after
	}
	if args[0] == "mysql" {
		if host = flags['h']; host == "" {
			return sh.fail(1, "ERROR 1045 (28000): Access denied for user '%s'@'localhost' (using password: %s)\n", map[bool]string{true: "root", false: flags['u']}[flags['u'] == ""],
				map[bool]string{true: "YES", false: "NO"}[flags['p'] != ""])
		}
		return sh.fail(1, "ERROR 2003 (HY000): Can't connect to MySQL server on '%s:%s' (113)\n", host, port)
	}
	if host == "" {
		return sh.fail(1, "usage: %s host\n", args[0])
	}
	if p := flags['p']; p != "" && args[0] == "ssh" {
		port = p
	}
	why := "Network is unreachable"
	if ip := net.ParseIP(host); ip == nil {
		why = "Temporary failure in name resolution"
	} else if ip.IsPrivate() {
		why = "No route to host"
	}
	switch args[0] {
	case "ping":
		return sh.fail(2, "ping: %s: %s\n", host, why)
	case "ssh", "scp":
		if strings.HasPrefix(why, "Temporary") {
			return sh.fail(255, "ssh: Could not resolve hostname %s: %s\n", host, why)
		}
		return sh.fail(255, "ssh: connect to host %s port %s: %s\n", host, port, why)
	}
	return sh.fail(1, "%s: connect to address %s: %s\n", args[0], host, why)
}

// --- The shell itself -------------------------------------------------------------------------------------------

func shSh(sh *fakeShell, args []string, stdin string, depth int) (string, string) {
	for i, a := range args[1:] {
		if strings.HasPrefix(a, "-") && strings.HasSuffix(a, "c") && i+2 < len(args) {
			return sh.split(args[i+2], depth+1)
		}
	}
	if _, rest := options(args, ""); len(rest) > 0 {
		f := sh.fs[sh.abs(rest[0])]
		if f == nil {
			return sh.fail(127, "%s: %s: No such file or directory\n", args[0], rest[0])
		}
		return sh.split(f.data, depth+1)
	}
	if stdin != "" {
		return sh.split(stdin, depth+1)
	}
	if depth == 0 && len(sh.nested) < 8 {
		sh.nested = append(sh.nested, args[0])
	}
	return "", ""
}

var busyboxVersions = map[string]string{"22.04": "v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3)", "24.04": "v1.36.1 (Ubuntu 1:1.36.1-6ubuntu3)", "12": "v1.35.0 (Debian 1:1.35.0-4+b3)"}

func shBusybox(sh *fakeShell, args []string, stdin string, depth int) (string, string) {
	if len(args) == 1 {
		version := busyboxVersions[sh.p.OSVersion]
		if version == "" {
			version = "v1.35.0"
		}
		return "BusyBox " + version + " multi-call binary.\nBusyBox is copyrighted by many authors between 1998-2015.\nLicensed under GPLv2. See source distribution for detailed\ncopyright notices.\n\n" +
			"Usage: busybox [function [arguments]...]\n   or: busybox --list[-full]\n\nCurrently defined functions:\n\t[, [[, ash, awk, base64, cat, chmod, cp, cut, date, dd, df, echo, env, false, find, free, ftpget,\n" +
			"\tgrep, gunzip, head, hostname, id, ifconfig, kill, killall, ls, mkdir, mount, mv, nc, netstat, ping,\n\tprintf, ps, pwd, rm, sed, sh, sleep, sort, stat, tail, tar, telnet, tftp, top, touch, tr, true,\n\tuname, uniq, uptime, vi, wc, wget, which, xargs\n", ""
	}
	name := args[1]
	if name == "ash" {
		name = "sh"
	}
	known, ok := shellCommands[name]
	if !ok || name == "curl" || name == "bash" || name == "busybox" || depth >= shellDepth {
		return sh.fail(127, "%s: applet not found\n", printable([]byte(args[1]), 64))
	}
	return known(sh, append([]string{name}, args[2:]...), stdin, depth+1)
}

func shEval(sh *fakeShell, args []string, _ string, depth int) (string, string) {
	return sh.split(strings.Join(args[1:], " "), depth+1)
}

func shSource(sh *fakeShell, args []string, _ string, depth int) (string, string) {
	if len(args) < 2 {
		return "", ""
	}
	f := sh.fs[sh.abs(args[1])]
	if f == nil {
		return sh.fail(1, "bash: %s: No such file or directory\n", args[1])
	}
	return sh.split(f.data, depth+1)
}

func shTimeout(sh *fakeShell, args []string, stdin string, depth int) (string, string) {
	_, rest := options(args, "sk")
	if len(rest) < 2 || depth >= shellDepth {
		return "", ""
	}
	out, bad, _ := sh.start(rest[1:], stdin, depth+1)
	return out, bad
}

func shWhich(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	var out, bad strings.Builder
	_, names := options(args, "")
	for _, n := range names {
		at := ""
		for _, dir := range []string{"/usr/sbin/", "/usr/bin/"} {
			if sh.fs[dir+n] != nil {
				at = dir + n
			}
		}
		switch {
		case at != "" && args[0] == "type":
			out.WriteString(n + " is " + at + "\n")
		case at != "":
			out.WriteString(at + "\n")
		default:
			if sh.status = 1; args[0] == "type" {
				bad.WriteString("bash: type: " + n + ": not found\n")
			}
		}
	}
	return out.String(), bad.String()
}

func shHistory(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	if flags, _ := options(args, ""); flags['c'] != "" {
		sh.fs[sh.home()+"/.bash_history"] = &shellFile{mode: 0o600, owner: sh.user, at: time.Now().UTC()}
		sh.typed = nil
		return "", ""
	}
	var b strings.Builder
	for i, l := range append(linesOf(sh.fs[sh.home()+"/.bash_history"].orEmpty()), sh.typed...) {
		fmt.Fprintf(&b, "%5d  %s\n", i+1, l)
	}
	return b.String(), ""
}

func shExport(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	for _, a := range args[1:] {
		if name, value, ok := strings.Cut(a, "="); ok && len(sh.vars) < 256 {
			sh.vars[name] = clip(value, 4096)
		}
	}
	return "", ""
}

func shUnset(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	for _, a := range args[1:] {
		delete(sh.vars, a)
	}
	return "", ""
}

func shEnv(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	if len(args) > 1 {
		if args[0] == "printenv" {
			return sh.vars[args[1]] + "\n", ""
		}
		return "", ""
	}
	sh.vars["PWD"] = sh.cwd
	var out []string
	for k, v := range sh.vars {
		out = append(out, k+"="+v)
	}
	slices.Sort(out)
	return joined(out), ""
}

func shFalse(sh *fakeShell, _ []string, _ string, _ int) (string, string) { return sh.fail(1, "") }

func shTest(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	a := args[1:]
	for len(a) > 0 && (a[len(a)-1] == "]" || a[len(a)-1] == "]]") {
		a = a[:len(a)-1]
	}
	no := len(a) > 0 && a[0] == "!"
	if no {
		a = a[1:]
	}
	yes := false
	switch len(a) {
	case 1:
		yes = a[0] != ""
	case 2:
		f := sh.fs[sh.abs(a[1])]
		switch a[0] {
		case "-d":
			yes = f != nil && f.dir
		case "-f":
			yes = f != nil && !f.dir
		case "-s":
			yes = f != nil && f.length() > 0
		case "-x":
			yes = f != nil && f.mode&0o111 != 0
		case "-e", "-r", "-w":
			yes = f != nil
		case "-n":
			yes = a[1] != ""
		case "-z":
			yes = a[1] == ""
		}
	case 3:
		x, _ := strconv.Atoi(a[0])
		y, _ := strconv.Atoi(a[2])
		yes = map[string]bool{"=": a[0] == a[2], "==": a[0] == a[2], "!=": a[0] != a[2], "-eq": x == y, "-ne": x != y, "-gt": x > y, "-lt": x < y,
			"-ge": x >= y, "-le": x <= y}[a[1]]
	}
	if yes == no {
		sh.status = 1
	}
	return "", ""
}

func shEnable(*fakeShell, []string, string, int) (string, string) {
	return "enable " + strings.ReplaceAll(". : [ alias bg bind break builtin caller cd command compgen complete compopt continue declare dirs disown echo enable eval exec exit "+
		"export false fc fg getopts hash help history jobs kill let local logout mapfile popd printf pushd pwd read readarray readonly return set shift shopt source "+
		"suspend test times trap true type typeset ulimit umask unalias unset wait", " ", "\nenable ") + "\n", ""
}

func shKillall(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	_, names := options(args, "s")
	var bad strings.Builder
	for _, n := range names {
		sh.status = 1
		bad.WriteString(n + ": no process found\n")
	}
	return "", bad.String()
}

func shCrontab(sh *fakeShell, args []string, stdin string, _ int) (string, string) {
	flags, rest := options(args, "u")
	switch {
	case flags['l'] != "":
		if sh.cron == "" {
			return sh.fail(1, "no crontab for root\n")
		}
		return sh.cron, ""
	case flags['r'] != "":
		sh.cron = ""
	case len(rest) > 0 || slices.Contains(args, "-"):
		text, bad := sh.texts("crontab", rest, stdin)
		sh.cron = clip(text, 8192)
		return "", bad
	}
	return "", ""
}

func shService(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	_, rest := options(args, "")
	unit, what := "", ""
	if len(rest) > 1 {
		what, unit = rest[0], rest[1]
		if args[0] == "service" {
			unit, what = what, unit
		}
	}
	unit = strings.TrimSuffix(unit, ".service")
	pid := map[string]int{"nginx": sh.p.PIDs[0], "mysql": sh.p.PIDs[1], "ssh": sh.p.PIDs[0] - 40, "sshd": sh.p.PIDs[0] - 40, "cron": sh.p.PIDs[1] + 7}[unit]
	switch {
	case what == "is-active" && pid > 0:
		return "active\n", ""
	case what == "is-active":
		sh.status = 3
		return "inactive\n", ""
	case what == "status" && pid > 0:
		return fmt.Sprintf("● %[1]s.service - %[1]s\n     Loaded: loaded (/lib/systemd/system/%[1]s.service; enabled; vendor preset: enabled)\n     Active: active (running) since %[2]s\n   Main PID: %[3]d (%[1]s)\n",
			unit, sh.p.LastLogin.AddDate(0, 0, -sh.p.UptimeDays).Format("Mon 2006-01-02 15:04:05 UTC"), pid), ""
	case pid == 0 && unit != "" && what != "daemon-reload":
		if what == "status" {
			return sh.fail(4, "Unit %s.service could not be found.\n", unit)
		}
		return sh.fail(5, "Failed to %s %s.service: Unit %s.service not found.\n", what, unit, unit)
	}
	return "", ""
}

func shIptables(_ *fakeShell, args []string, _ string, _ int) (string, string) {
	if flags, _ := options(args, ""); flags['L'] == "" {
		return "", ""
	}
	return "Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination         \n\nChain FORWARD (policy ACCEPT)\ntarget     prot opt source               destination         \n\n" +
		"Chain OUTPUT (policy ACCEPT)\ntarget     prot opt source               destination         \n", ""
}

func shPasswd(*fakeShell, []string, string, int) (string, string) {
	return "", "passwd: password updated successfully\n"
}

func shApt(sh *fakeShell, args []string, _ string, _ int) (string, string) {
	if apt := strings.HasPrefix(args[0], "apt"); apt == (sh.p.OSID == "rocky") {
		return sh.fail(127, "bash: %s: command not found\n", args[0])
	}
	_, rest := options(args, "")
	if sh.p.OSID == "rocky" {
		return sh.fail(1, "Error: Failed to download metadata for repo 'baseos': Cannot prepare internal mirrorlist: Curl error (6): Couldn't resolve host name\n")
	}
	if len(rest) > 1 && rest[0] == "install" {
		return sh.fail(100, "Reading package lists... Done\nBuilding dependency tree... Done\nE: Unable to locate package %s\n", rest[len(rest)-1])
	}
	return "Reading package lists... Done\n", ""
}
