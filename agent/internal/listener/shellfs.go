package listener

import (
	"encoding/base64"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
)

// The files of the fake shell. What every install of a distribution has is
// alike everywhere, as it is on real ones; what people leave behind (notes,
// scripts, a history) is put together from the persona, so no two decoys hold
// the same (docs/fingerprinting.md).

type shellFile struct {
	data    string
	mode    int
	owner   string
	at      time.Time
	size    int // shown instead of len(data) when set
	dir     bool
	program bool // one of the system's own, known to shellCommands
}

func (f *shellFile) length() int {
	if f.dir {
		return 4096
	}
	return max(f.size, len(f.data))
}

// binaries are the programs `ls` and `which` show.
var binaries = strings.Fields(`awk base64 basename bash bunzip2 busybox bzip2 cat chattr chmod chown clear cmp cp crontab curl cut
	date dd df diff dirname dmesg du echo egrep env expr false fgrep file find free gawk getent grep groups gunzip gzip head hostname
	id install ip iptables journalctl kill killall last less ln locale login ls lsattr lsb_release lscpu lsof md5sum mkdir mktemp more
	mount mv mysql mysqldump nano netstat nohup nproc openssl passwd perl pgrep ping pkill printf ps pwd python3 readlink rm rmdir rsync
	scp sed seq service sh sha256sum shuf sleep sort ss ssh ssh-keygen stat strings stty su sudo systemctl tac tail tar tee test tftp
	timeout top touch tr true tty umount uname uniq uptime useradd usermod vi vim w watch wc wget which who whoami xargs xxd yes zcat`)

// elf is how a 64-bit program for this machine begins.
const elf = "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00>\x00\x01\x00\x00\x00\xd0j\x00\x00\x00\x00\x00\x00" +
	"@\x00\x00\x00\x00\x00\x00\x00\x00\x13\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00@\x008\x00\r\x00@\x00\x1f\x00\x1e\x00"

// cores and memory (kB) of the host the persona is.
func (p *Persona) cores() int { return []int{2, 4, 8, 16}[p.stream("cores").n(4)] }

// setuid are the programs any Linux host runs as root for everybody: what
// "find / -perm -4000" is asked for.
var setuid = []string{"passwd", "su", "sudo", "mount", "umount", "chsh", "newgrp"}

func (p *Persona) memoryKB() int {
	d := p.stream("memory")
	return p.cores()*[]int{2, 4}[d.n(2)]*1024*1024 - 40000 - d.n(90000)
}

func seedFiles(host string, p *Persona) map[string]*shellFile {
	d := p.stream("shell")
	installed := p.LastLogin.AddDate(0, 0, -p.UptimeDays-20-d.n(400))
	fs := map[string]*shellFile{}
	dir := func(owner string, mode int, names ...string) {
		for _, name := range names {
			fs[name] = &shellFile{dir: true, mode: mode, owner: owner, at: installed.Add(time.Duration(d.n(80000)) * time.Second)}
		}
	}
	put := func(name, owner string, mode int, at time.Time, text string) {
		fs[name] = &shellFile{data: text, mode: mode, owner: owner, at: at}
	}
	admin := p.Admin
	dir("root", 0o755, "/", "/boot", "/dev", "/etc", "/etc/cron.d", "/etc/ssh", "/etc/systemd", "/etc/systemd/system", "/home", "/media", "/mnt",
		"/opt", "/proc", "/run", "/srv", "/sys", "/usr", "/usr/bin", "/usr/lib", "/usr/local", "/usr/local/bin", "/usr/sbin", "/usr/share",
		"/var", "/var/backups", "/var/cache", "/var/lib", "/var/log", "/var/spool", "/var/www", "/bin", "/sbin", "/lib")
	dir("root", 0o1777, "/tmp", "/var/tmp", "/dev/shm")
	dir("root", 0o700, "/root", "/root/.ssh")
	dir(admin, 0o750, "/home/"+admin)
	dir("www-data", 0o755, "/var/www/html")
	for i, name := range binaries {
		size := 14000 + int(p.Seed>>(i%40)%9)*4096 + len(name)*3000
		fs["/usr/bin/"+name] = &shellFile{data: elf, mode: 0o755, owner: "root", at: installed, size: size, program: true}
		fs["/bin/"+name] = fs["/usr/bin/"+name]
	}
	for _, name := range []string{"iptables", "useradd", "usermod", "service", "ip", "sshd", "nginx", "reboot", "shutdown"} {
		fs["/usr/sbin/"+name] = &shellFile{data: elf, mode: 0o755, owner: "root", at: installed, size: 90000, program: true}
		fs["/sbin/"+name] = fs["/usr/sbin/"+name]
	}

	put("/etc/hostname", "root", 0o644, installed, host+"\n")
	put("/etc/hosts", "root", 0o644, installed, "127.0.0.1 localhost\n127.0.1.1 "+host+"\n\n::1     ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\n")
	put("/etc/resolv.conf", "root", 0o644, installed, "nameserver "+p.lan(1)+"\nsearch "+strings.ToLower(p.Domain)+".local\n")
	put("/etc/os-release", "root", 0o644, installed, fmt.Sprintf("PRETTY_NAME=\"%s\"\nNAME=\"%s\"\nVERSION_ID=\"%s\"\nID=%s\n",
		p.OS, map[string]string{"ubuntu": "Ubuntu", "debian": "Debian GNU/Linux", "rocky": "Rocky Linux"}[p.OSID], p.OSVersion, p.OSID))
	put("/etc/issue", "root", 0o644, installed, strings.ReplaceAll(p.Issue, "\r\n", "\n")+" \\n \\l\n\n")
	put("/etc/crontab", "root", 0o644, installed, "SHELL=/bin/sh\n\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n"+
		"25 6\t* * *\troot\ttest -x /usr/sbin/anacron || run-parts --report /etc/cron.daily\n")
	users := "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\n" +
		"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n" +
		"sshd:x:110:65534::/run/sshd:/usr/sbin/nologin\nmysql:x:112:117:MySQL Server,,,:/nonexistent:/bin/false\n" +
		admin + ":x:1000:1000:" + admin + ",,,:/home/" + admin + ":/bin/bash\n"
	put("/etc/passwd", "root", 0o644, installed, users)
	put("/etc/group", "root", 0o644, installed, "root:x:0:\nadm:x:4:syslog,"+admin+"\nsudo:x:27:"+admin+"\nwww-data:x:33:\nmysql:x:117:\n"+admin+":x:1000:\n")
	var shadow strings.Builder
	for _, line := range strings.Split(strings.TrimSpace(users), "\n") {
		name, _, _ := strings.Cut(line, ":")
		secret := "*"
		if name == "root" || name == admin { // Drawn at random: the hash of nothing.
			secret = "$6$" + d.id(16) + "$" + d.id(86)
		}
		fmt.Fprintf(&shadow, "%s:%s:%d:0:99999:7:::\n", name, secret, installed.Unix()/86400)
	}
	put("/etc/shadow", "root", 0o640, installed, shadow.String())

	cores := p.cores()
	var cpu strings.Builder
	vendor := "GenuineIntel"
	if strings.HasPrefix(p.CPU, "AMD") {
		vendor = "AuthenticAMD"
	}
	mhz := 2100 + d.n(1500)
	for i := range cores {
		fmt.Fprintf(&cpu, "processor\t: %d\nvendor_id\t: %s\nmodel name\t: %s\ncpu MHz\t\t: %d.%03d\ncache size\t: %d KB\nphysical id\t: 0\nsiblings\t: %d\n"+
			"core id\t\t: %d\ncpu cores\t: %d\nfpu\t\t: yes\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx lm sse4_1 sse4_2 aes avx avx2\n"+
			"bogomips\t: %d.00\n\n", i, vendor, p.CPU, mhz, d.n(1000), 16384, cores, i, cores, mhz*2)
	}
	now := time.Now().UTC()
	put("/proc/cpuinfo", "root", 0o444, now, cpu.String())
	put("/proc/version", "root", 0o444, now, p.ProcVersion+"\n")
	put("/proc/mounts", "root", 0o444, now, "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"+
		"/dev/sda1 / ext4 rw,relatime,errors=remount-ro 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\ntmpfs /run tmpfs rw,nosuid,nodev,mode=755 0 0\n")
	// meminfo, loadavg and uptime move: fakeShell.moves writes them.

	key := func() string {
		return "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 "+d.hex(16)))
	}
	recent := func() time.Time { return p.LastLogin.Add(-time.Duration(d.n(90*86400)) * time.Second) }
	put("/root/.ssh/authorized_keys", "root", 0o600, recent(), key()+" "+admin+"@"+d.pick([]string{"laptop", "bastion", "ws-04", "mgmt01", "desktop", "thinkpad"})+"\n")
	put("/root/.bashrc", "root", 0o644, installed, "# ~/.bashrc: executed by bash(1) for non-login shells.\n\n# export LS_OPTIONS='--color=auto'\n# alias ls='ls $LS_OPTIONS'\n")
	put("/root/.bash_history", "root", 0o600, p.LastLogin, p.shellHistory(d))
	note, text := p.shellNote(d)
	put("/root/"+note, "root", 0o644, recent(), text)
	script, body := p.shellScript(d)
	put("/home/"+admin+"/"+script, admin, 0o755, recent(), body)
	put("/home/"+admin+"/.bashrc", admin, 0o644, installed, "# ~/.bashrc: executed by bash(1) for non-login shells.\n")
	put("/var/www/html/index.html", "www-data", 0o644, recent(), "<!doctype html>\n<title>"+host+"</title>\n<p>It works.</p>\n")
	put("/var/www/html/.env", "www-data", 0o640, recent(), p.shellEnv(d))
	put("/var/log/auth.log", "root", 0o640, p.LastLogin, fmt.Sprintf("%[1]s %[2]s sshd[%[3]d]: Accepted publickey for %[4]s from %[5]s port %[6]d ssh2\n%[1]s %[2]s sudo: %[4]s : TTY=pts/0 ; PWD=/home/%[4]s ; USER=root ; COMMAND=/usr/bin/su -\n",
		p.LastLogin.Format("Jan _2 15:04:05"), host, p.PIDs[2]-9, admin, p.LoginFrom, 40000+d.n(20000))+
		fmt.Sprintf("%s %s login[%d]: ROOT LOGIN on '/dev/pts/0'\n", now.Format("Jan _2 15:04:05"), host, p.PIDs[2]-1))
	fs["/var/log/auth.log"].at = now
	log := p.lately(host, now)
	put("/var/log/syslog", "root", 0o640, lastLine(log, now), log)
	put("/var/log/wtmp", "root", 0o664, now, strings.Repeat("\x00", 384))
	put("/run/utmp", "root", 0o664, now, strings.Repeat("\x00", 384))
	for _, name := range setuid {
		for _, at := range []string{"/usr/bin/", "/bin/"} {
			fs[at+name] = &shellFile{data: elf, mode: 0o4755, owner: "root", at: installed, size: 30000 + len(name)*5208, program: true}
		}
	}
	return fs
}

func (p *Persona) bootedAt() time.Time { return p.LastLogin.AddDate(0, 0, -p.UptimeDays) }

// upSeconds is how long the host has been up.
func (p *Persona) upSeconds() int { return int(time.Since(p.bootedAt()).Seconds()) }

// some are n different ones of from, in a drawn order.
func (d *draw) some(n int, from []string) []string {
	left, out := slices.Clone(from), []string{}
	for ; n > 0 && len(left) > 0; n-- {
		i := d.n(len(left))
		out = append(out, left[i])
		left = slices.Delete(left, i, i+1)
	}
	return out
}

func (p *Persona) shellHistory(d *draw) string {
	unit := d.pick([]string{"nginx", "mysql", "redis-server", "docker", "postgresql", "php8.1-fpm", "cron", "apache2"})
	db, other := p.DBs[0], p.lan(10+d.n(200))
	lines := d.some(7+d.n(8), []string{
		"ls", "ls -la", "cd /var/www/html", "systemctl status " + unit, "systemctl restart " + unit, "journalctl -u " + unit + " -n 50",
		"tail -f /var/log/syslog", "df -h", "free -m", "top", "htop", "mysql -u root " + db, "mysqldump " + db + " | gzip > /var/backups/" + db + ".sql.gz",
		"ssh " + p.Admin + "@" + other, "scp /var/backups/" + db + ".sql.gz " + p.Admin + "@" + other + ":/srv/", "ping " + other, "apt update", "apt upgrade -y",
		"vi /etc/hosts", "nano /etc/crontab", "crontab -l", "crontab -e", "docker ps", "docker compose up -d", "git pull", "exit", "su - " + p.Admin,
		"chown -R www-data: /var/www/" + db, "ip a", "ss -tlnp", "last", "reboot", "ufw status", "cat /etc/passwd", "history", "less /var/log/auth.log",
		"find / -size +500M", "du -sh /var/*", "certbot renew --dry-run", "useradd -m " + p.Admin, "visudo", "cd", "pwd", "clear",
	})
	return strings.Join(lines, "\n") + "\n"
}

func (p *Persona) shellNote(d *draw) (name, text string) {
	when := p.LastLogin.AddDate(0, 0, -5-d.n(60))
	backup, db := p.lan(10+d.n(60)), p.lan(80+d.n(60))
	person := d.pick([]string{"Sam", "Priya", "Marek", "Dana", "Jonas", "Leila", "Chris", "Ana", "Yusuf", "Kim"})
	head := d.pick([]string{"", "TODO\n", "Notes " + when.Format("2006-01-02") + "\n", person + ", please read\n", "handover " + when.Format("02.01.2006") + "\n", "# " + p.Linux + "\n"})
	mark := d.pick([]string{"- ", "* ", "", "[ ] ", "> "})
	lines := d.some(2+d.n(4), []string{
		"backups go to " + backup + " every night, " + d.pick([]string{"check the log on Mondays", "keep 14 days", "disk is nearly full there"}),
		"ask " + person + " before restarting " + d.pick([]string{"mysql", "nginx", "the VPN", "the report job"}),
		p.DBs[0] + " database moves to " + db + " " + d.pick([]string{"next month", "after the audit", "in Q" + fmt.Sprint(1+d.n(4))}),
		"certificate expires " + when.AddDate(0, 3+d.n(8), 0).Format("2 Jan 2006"),
		"old " + p.DBs[1] + " dump still in /var/backups, delete when " + person + " is done",
		"firewall change needed: " + backup + " to " + db + " port " + d.pick([]string{"3306", "5432", "22", "445"}),
		"rotate the keys " + d.pick([]string{"before the audit", "this quarter", "when " + person + " leaves"}),
		"printer on " + p.lan(200+d.n(50)) + " keeps falling off the network",
		"do not reboot during " + d.pick([]string{"month end", "the import (02:00 to 04:00)", "office hours"}),
		"root mail goes to " + strings.ToLower(person) + "@" + strings.ToLower(p.Domain) + ".local",
	})
	var b strings.Builder
	b.WriteString(head)
	for _, l := range lines {
		b.WriteString(mark + l + "\n")
	}
	return d.pick([]string{"notes.txt", "todo", "TODO.md", "README", "handover.txt", "notes", "readme.first", "migration.txt", "server-notes.md"}), b.String()
}

func (p *Persona) shellScript(d *draw) (name, text string) {
	to := p.lan(10 + d.n(200))
	db := p.DBs[0]
	switch d.n(4) {
	case 0:
		return d.pick([]string{"deploy.sh", "release.sh", "push.sh", "ship.sh"}), "#!/bin/" + d.pick([]string{"sh", "bash"}) + "\nset -e\ncd /srv/" + db +
			"\ngit pull\nrsync -a --delete " + d.pick([]string{"build/", "dist/", "public/"}) + " " + to + ":/var/www/" + db + "/\n"
	case 1:
		return d.pick([]string{"backup.sh", "nightly.sh", "dump-db.sh"}), "#!/bin/bash\nF=/var/backups/" + db + "-$(date +%F).sql.gz\nmysqldump " + db + " | gzip > $F\nscp $F " +
			p.Admin + "@" + to + ":" + d.pick([]string{"/srv/backup/", "/data/dumps/", "/mnt/nas/"}) + "\n"
	case 2:
		return d.pick([]string{"check.sh", "health.sh", "watch.sh"}), "#!/bin/sh\nfor h in " + to + " " + p.lan(1) + "; do\n  ping -c1 -W2 $h >/dev/null || echo \"$h down\" | mail -s alert " + p.Admin + "\ndone\n"
	}
	return d.pick([]string{"cleanup.sh", "rotate.sh", "housekeeping.sh"}), "#!/bin/sh\nfind /var/backups -mtime +" + fmt.Sprint(7+d.n(30)) + " -delete\nfind /tmp -mtime +" + fmt.Sprint(2+d.n(9)) + " -delete\n"
}

func (p *Persona) shellEnv(d *draw) string {
	at, db := p.lan(20+d.n(100)), p.DBs[d.n(2)]
	user := d.pick([]string{db, db + "_app", "app", "web", db + "user"})
	switch d.n(3) {
	case 0:
		return "APP_NAME=" + db + "\nAPP_ENV=production\nAPP_DEBUG=false\nAPP_KEY=base64:" + d.id(43) + "=\n\nDB_CONNECTION=mysql\nDB_HOST=" + at + "\nDB_PORT=3306\nDB_DATABASE=" + db + "\nDB_USERNAME=" + user + "\n"
	case 1:
		return "NODE_ENV=production\nPORT=" + fmt.Sprint(3000+d.n(5000)) + "\nDATABASE_HOST=" + at + "\nDATABASE_NAME=" + db + "\nDATABASE_USER=" + user + "\nSESSION_SECRET=" + d.hex(16) + "\n"
	}
	return "DEBUG=0\nSECRET_KEY=" + d.id(50) + "\nPOSTGRES_HOST=" + at + "\nPOSTGRES_DB=" + db + "\nPOSTGRES_USER=" + user + "\nREDIS_URL=redis://" + p.lan(20+d.n(100)) + ":6379/0\n"
}

// --- Looking and changing ---------------------------------------------------------------------------------------

// names are the entries of a directory, sorted.
func (sh *fakeShell) names(dir string) []string {
	prefix := strings.TrimSuffix(dir, "/") + "/"
	var out []string
	for name := range sh.fs {
		if rest, ok := strings.CutPrefix(name, prefix); ok && rest != "" && !strings.Contains(rest, "/") {
			out = append(out, rest)
		}
	}
	slices.Sort(out)
	return out
}

// write puts text in a file, in memory, within what a connection may keep;
// the answer is what the shell says went wrong.
func (sh *fakeShell) write(name, text string, more bool) string {
	if name == "/dev/null" || name == "/dev/stdout" || name == "/dev/tty" || name == "/dev/stderr" {
		return ""
	}
	f, parent := sh.fs[name], sh.fs[path.Dir(name)]
	switch {
	case f != nil && f.dir:
		return "Is a directory"
	case parent == nil:
		return "No such file or directory"
	case !parent.dir:
		return "Not a directory"
	case strings.HasPrefix(name, "/proc/") || strings.HasPrefix(name, "/sys/"):
		return "Permission denied"
	case f != nil && !sh.may(f, 2), f == nil && !sh.may(parent, 2), !sh.reaches(name):
		return "Permission denied"
	}
	if sh.written += len(text); sh.written > shellWrites || f == nil && sh.made >= shellFiles {
		return "No space left on device"
	}
	if f == nil {
		sh.made++
		f = &shellFile{mode: 0o644, owner: sh.user}
	} else {
		one := *f // /bin and /usr/bin share theirs.
		f = &one
	}
	if !more {
		f.data = ""
	}
	f.data, f.at, f.size, f.program = f.data+text, time.Now().UTC(), 0, false
	sh.fs[name], sh.changed = f, true
	return ""
}

func (sh *fakeShell) mkdir(name string) string {
	switch parent := sh.fs[path.Dir(name)]; {
	case sh.fs[name] != nil:
		return "File exists"
	case parent == nil:
		return "No such file or directory"
	case sh.made >= shellFiles:
		return "No space left on device"
	}
	sh.made++
	sh.fs[name], sh.changed = &shellFile{dir: true, mode: 0o755, owner: "root", at: time.Now().UTC()}, true
	return ""
}

// remove deletes a file, or a directory with what is in it.
func (sh *fakeShell) remove(name string) {
	for other := range sh.fs {
		if other != "/" && (other == name || strings.HasPrefix(other, strings.TrimSuffix(name, "/")+"/")) {
			delete(sh.fs, other)
			sh.changed = true
		}
	}
}

func (sh *fakeShell) glob(pattern string) (out []string) {
	dir, last := path.Split(pattern)
	if strings.ContainsAny(dir, "*?") {
		return nil
	}
	for _, name := range sh.names(sh.abs(dir)) {
		if ok, _ := path.Match(last, name); ok && (name[0] != '.' || last[0] == '.') {
			out = append(out, dir+name)
		}
	}
	return out
}

// listing is one `ls -l` line.
func (f *shellFile) listing(name string, links int) string {
	kind := "-"
	if f.dir {
		kind = "d"
	}
	bits := []byte("rwxrwxrwx")
	for i := range bits {
		if f.mode&(1<<(8-i)) == 0 {
			bits[i] = '-'
		}
	}
	if f.mode&0o1000 != 0 {
		bits[8] = 't'
	}
	when := f.at.Format("Jan _2 15:04")
	if time.Since(f.at) > 180*24*time.Hour {
		when = f.at.Format("Jan _2  2006")
	}
	return fmt.Sprintf("%s%s %d %-4s %-4s %7d %s %s\n", kind, bits, links, f.owner, f.owner, f.length(), when, name)
}
