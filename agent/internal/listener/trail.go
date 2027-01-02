package listener

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// Trails (docs/trails.md): what lies in one decoy leads to the next. And who
// is let into a decoy with research capture: whoever has a planted password,
// and whoever guesses one that people use. A server that opens to any password
// is a decoy, and trying a nonsense one is the first thing a checker does.

// TrailCapability is what an agent says that holds trails.
const TrailCapability = "trail"

// SetTrail gives the decoys what the manager lays; nil takes it away.
func (e *Engine) SetTrail(t *wire.Trail) { e.trail.Store(t.Within()) }

// leads are the sign-ins that lie in the decoy of h.
func (h hit) leads() []wire.Lead {
	if h.e == nil || h.p == nil {
		return nil
	}
	if t := h.e.trail.Load(); t != nil {
		return t.Leads[h.p.listener.ID]
	}
	return nil
}

// shared says whether the visitors of h's decoy all have one address.
func (h hit) shared() bool {
	if h.e.visits.shared.Load() {
		return true
	}
	t := h.e.trail.Load()
	return t != nil && slices.Contains(t.Shared, h.p.listener.ID)
}

// DoorOf is the fingerprint of a sign-in, as the manager makes it.
func DoorOf(salt, user, password string) string {
	m := hmac.New(sha256.New, []byte(salt))
	m.Write([]byte(user + "\x00" + password))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// hasDoors says whether any planted sign-in opens this decoy.
func (h hit) hasDoors() bool {
	if h.e == nil || h.p == nil {
		return false
	}
	t := h.e.trail.Load()
	return t != nil && len(t.Doors[h.p.listener.ID]) > 0
}

// planted says whether a sign-in is one that opens this decoy.
func (h hit) planted(user, password string) bool {
	if h.e == nil || h.p == nil {
		return false
	}
	t := h.e.trail.Load()
	return t != nil && t.Salt != "" && slices.Contains(t.Doors[h.p.listener.ID], DoorOf(t.Salt, user, password))
}

// admits says whether a sign-in opens a decoy with research capture. A planted
// one always does. Of the others one that people choose does, for the first
// account or two a visitor guesses; that account then has that password, and
// no other.
func (h hit) admits(v *visitor, user, password string) bool {
	if h.planted(user, password) {
		return true
	}
	if !chosen(user, password) {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if have, ok := v.in[user]; ok {
		return have == password
	}
	most := 1
	if h.e != nil {
		most += int(h.persona().Seed >> 7 % 2)
	}
	if len(v.in) >= most {
		return false
	}
	if v.in == nil {
		v.in = map[string]string{}
	}
	v.in[user] = password
	return true
}

// chosen says whether a password is one that somebody would choose, and not
// one that was drawn: words, names, years and the usual replacements.
func chosen(user, password string) bool {
	if password == "" || strings.EqualFold(user, password) {
		return true
	}
	if len(password) > 20 {
		return false
	}
	plain := strings.NewReplacer("@", "a", "0", "o", "$", "s", "3", "e", "5", "s").Replace(password)
	if strings.Trim(password, "0123456789") == "" {
		plain = password
	}
	changes, letters, vowels, last := 0, 0, 0, rune(0)
	for _, c := range plain {
		kind := 's'
		switch {
		case unicode.IsDigit(c):
			kind = 'd'
		case unicode.IsLetter(c):
			letters++
			if strings.ContainsRune("aeiouyAEIOUY", c) {
				vowels++
			}
			kind = 'l'
			if unicode.IsUpper(c) {
				kind = 'u'
			}
		}
		if last != 0 && kind != last && !(last == 'u' && kind == 'l') {
			changes++
		}
		last = kind
	}
	return changes <= 3 && (letters < 7 || vowels*7 >= letters)
}

// --- What lies there ----------------------------------------------------------------------------------------------

var clients = map[string]string{"mysql": "MySQL", "postgres": "Postgres", "ssh": "ssh", "telnet": "telnet", "ftp": "FTP", "redis": "Redis", "smb": "file share"}

// command is how somebody signs in with a lead on a command line.
func leadCommand(l wire.Lead, host string) string {
	switch l.Protocol {
	case "mysql":
		return fmt.Sprintf("mysql -h %s -P %d -u %s -p'%s'", host, l.Port, l.User, l.Password)
	case "postgres":
		return fmt.Sprintf("PGPASSWORD='%s' psql -h %s -p %d -U %s", l.Password, host, l.Port, l.User)
	case "redis":
		return fmt.Sprintf("redis-cli -h %s -p %d -a '%s' ping", host, l.Port, l.Password)
	case "ftp":
		return fmt.Sprintf("curl -s ftp://%s:%s@%s:%d/", l.User, l.Password, host, l.Port)
	case "smb":
		return fmt.Sprintf("smbclient //%s/backup -p %d -U '%s%%%s' -c ls", host, l.Port, l.User, l.Password)
	case "telnet":
		return fmt.Sprintf("telnet %s %d   # %s / %s", host, l.Port, l.User, l.Password)
	}
	return fmt.Sprintf("sshpass -p '%s' ssh -p %d %s@%s uptime", l.Password, l.Port, l.User, host)
}

func leadHost(l wire.Lead, here string) string {
	if l.Host == "" {
		return here
	}
	return l.Host
}

// plant lays leads in the shell: the first in the note somebody left, the
// second in a script, the third in the history. here is how this host calls
// itself.
func (sh *fakeShell) plant(leads []wire.Lead) {
	d := sh.p.stream("trail")
	add := func(name, text string) {
		if f := sh.fs[name]; f != nil && !f.dir {
			one := *f
			one.data += text
			sh.fs[name] = &one
		}
	}
	for i, l := range leads {
		host := leadHost(l, "127.0.0.1")
		switch i {
		case 0:
			what := clients[l.Protocol]
			add(sh.noteName(), d.pick([]string{
				fmt.Sprintf("%s on %s:%d, user %s, password %s\n", what, host, l.Port, l.User, l.Password),
				fmt.Sprintf("new %s login: %s / %s  (%s port %d)\n", what, l.User, l.Password, host, l.Port),
				fmt.Sprintf("%s %s:%d  %s  %s  - do not change before the migration\n", what, host, l.Port, l.User, l.Password),
			}))
		case 1:
			name := d.pick([]string{"/usr/local/bin/check-backup.sh", "/usr/local/bin/sync-report.sh", "/opt/nightly-export.sh"})
			sh.fs[name] = &shellFile{data: "#!/bin/sh\n# runs from cron, see /etc/cron.d\nset -e\n" + leadCommand(l, host) + " >/dev/null\n", mode: 0o755, owner: "root",
				at: sh.p.LastLogin.Add(-9 * 24 * time.Hour)}
			sh.fs["/etc/cron.d/"+strings.TrimSuffix(name[strings.LastIndex(name, "/")+1:], ".sh")] = &shellFile{
				data: fmt.Sprintf("%d %d * * *\troot\t%s\n", d.n(60), 1+d.n(5), name), mode: 0o644, owner: "root", at: sh.p.LastLogin.Add(-9 * 24 * time.Hour)}
		default:
			if f := sh.fs[sh.home()+"/.bash_history"]; f != nil {
				one, lines := *f, linesOf(f.data)
				at := len(lines) / 2
				lines = slices.Insert(lines, at, leadCommand(l, host))
				one.data = strings.Join(lines, "\n") + "\n"
				sh.fs[sh.home()+"/.bash_history"] = &one
			}
		}
	}
}

// noteName is the file in the user's home that is somebody's note.
func (sh *fakeShell) noteName() string {
	home := sh.home() + "/"
	best := home + "notes.txt"
	var notes []string
	for name, f := range sh.fs {
		if rest, ok := strings.CutPrefix(name, home); ok && !f.dir && !strings.HasPrefix(rest, ".") && !strings.Contains(rest, "/") && !f.program && f.mode&0o111 == 0 {
			notes = append(notes, name)
		}
	}
	if len(notes) > 0 {
		return slices.Min(notes)
	}
	sh.fs[best] = &shellFile{mode: 0o644, owner: sh.user, at: sh.p.LastLogin}
	return best
}

// leadRows are a lead as an application's settings keep it: name and value.
func leadRows(l wire.Lead, here string) [][2]string {
	what := map[string]string{"mysql": "reporting", "postgres": "warehouse", "ssh": "jobs", "telnet": "console", "ftp": "export", "redis": "cache", "smb": "archive"}[l.Protocol]
	if what == "" {
		what = "remote"
	}
	return [][2]string{{what + "_host", leadHost(l, here)}, {what + "_port", fmt.Sprint(l.Port)}, {what + "_user", l.User}, {what + "_password", l.Password}}
}

// arrived sends a sign-in with a planted password at once: the connection's
// own event comes when it ends, and that can be a long time.
func (h hit) arrived(user, password string, detail func() *wire.Detail) {
	if !h.planted(user, password) {
		return
	}
	d := detail()
	d.Session = nil // The session is the connection's last event's.
	h.emitAt(time.Now(), nil, "connect", "accepted", d)
}
