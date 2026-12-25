package crumbs

import (
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// What this file allows is all a manager can put into somebody's profile,
// whoever runs that manager. An SSH setting can start a program (ProxyCommand,
// LocalCommand, Match exec), a history line is a command one key press away,
// and a registry key can start one at sign-in. So the agent takes only the
// exact shapes its breadcrumbs have (deceptionfield/breadcrumbs.py; both sides
// are held to testdata/manager.json) and refuses the whole edit otherwise.

const (
	hostShape  = `[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?`
	portShape  = `[0-9]{1,5}`
	userShape  = `[A-Za-z0-9][A-Za-z0-9._@\\-]{0,63}` // never a leading "-", which would be an option
	wordShape  = `[A-Za-z0-9]{1,64}![0-9]`            // a breadcrumb's password
	aliasShape = `[A-Za-z0-9][A-Za-z0-9-]{0,39}`      // no dot or wildcard: never a name like github.com
)

func whole(shape string) *regexp.Regexp {
	return regexp.MustCompile("^(?:" + strings.NewReplacer("HOST", hostShape, "PORT", portShape, "USER", userShape, "WORD", wordShape).Replace(shape) + ")$")
}

var (
	aliasForm = whole(aliasShape)
	hostForm  = whole("HOST")
	userForm  = whole("USER")
	hexForm   = whole(`[0-9A-F]{2,400}`)

	unixLines = []*regexp.Regexp{
		whole(`ssh (?:-p PORT )?USER@HOST`),
		whole(`sshpass -p 'WORD' ssh (?:-p PORT )?USER@HOST 'df -h /srv/backups'`),
		whole(`mysql -h HOST -P PORT -u USER -p'WORD' reporting`),
		whole(`smbclient //HOST/backups -U 'USER%WORD' -c ls`),
		whole(`curl -u 'USER:WORD' ftp://HOST:PORT/backups/`), // gitleaks:allow (a pattern)
		whole(`redis-cli -h HOST -p PORT -a 'WORD' info keyspace`),
	}
	powershellLines = []*regexp.Regexp{
		whole(`plink\.exe -ssh -P PORT -l USER -pw WORD HOST "df -h /srv/backups"`),
		whole(`mysql\.exe -h HOST -P PORT -u USER -pWORD reporting`),
		whole(`net use \\\\HOST\\backups /user:CORP\\USER WORD`),
		whole(`curl\.exe -u USER:WORD ftp://HOST:PORT/backups/`), // gitleaks:allow (a pattern)
		whole(`redis-cli\.exe -h HOST -p PORT -a WORD info keyspace`),
	}
	sshSettings = map[string]*regexp.Regexp{
		"HostName": hostForm, "Port": whole("PORT"), "User": userForm, "ServerAliveInterval": whole(`[0-9]{1,4}`),
	}
	roots = map[string]string{
		"putty":  `Software\SimonTatham\PuTTY\Sessions`,
		"winscp": `Software\Martin Prikryl\WinSCP 2\Sessions`,
	}
)

// allowedLines says whether every line is one of the shapes.
func allowedLines(lines []string, shapes []*regexp.Regexp) bool {
	for _, l := range lines {
		if !slices.ContainsFunc(shapes, func(r *regexp.Regexp) bool { return r.MatchString(l) }) {
			return false
		}
	}
	return true
}

// sshAlias is the name a block gives its host, if the block is one Host entry
// with nothing but an address, a port, a user and a keep-alive.
func sshAlias(block string) (string, bool) {
	lines := strings.Split(strings.TrimSuffix(block, "\n"), "\n")
	name, ok := strings.CutPrefix(lines[0], "Host ")
	if !ok || !aliasForm.MatchString(name) {
		return "", false
	}
	target := ""
	for _, l := range lines[1:] {
		key, value, _ := strings.Cut(strings.TrimLeft(l, " "), " ")
		form := sshSettings[key]
		if form == nil || !form.MatchString(value) {
			return "", false
		}
		if key == "HostName" {
			target = value
		}
	}
	// The name says where it leads: prod is prod.something, or build-7 an
	// address that ends in 7. Another name for a host could draw people there.
	if ip, err := netip.ParseAddr(target); err == nil && ip.Is4() {
		return name, name == "build-"+strconv.Itoa(int(ip.As4()[3]))
	}
	first, _, _ := strings.Cut(target, ".")
	return name, name == first[:min(len(first), 40)] && name != ""
}

// usesHost says whether this user's SSH knows a host by that name already:
// their own settings and habits are never led elsewhere.
func usesHost(dir, name string) bool {
	config, _ := os.ReadFile(filepath.Join(dir, "config"))
	for l := range strings.Lines(string(config)) {
		f := strings.FieldsFunc(l, func(r rune) bool { return strings.ContainsRune(" \t\r\n=\"", r) })
		if len(f) > 1 && strings.EqualFold(f[0], "Host") && slices.Contains(f[1:], name) {
			return true
		}
	}
	known, _ := os.ReadFile(filepath.Join(dir, "known_hosts"))
	for l := range strings.Lines(string(known)) {
		names, _, _ := strings.Cut(l, " ")
		for n := range strings.SplitSeq(names, ",") {
			n, _, _ = strings.Cut(strings.TrimPrefix(n, "["), "]")
			if strings.EqualFold(n, name) {
				return true
			}
		}
	}
	return false
}

// allowedSession says whether a saved session of kind holds an address, a
// port, a user and a password, and nothing else: PuTTY's others can start a
// local program too.
func allowedSession(kind string, c sessionContent) bool {
	if c.Root != roots[kind] || !aliasForm.MatchString(c.Name) {
		return false
	}
	for _, v := range c.Values {
		number := v.Dword != nil
		ok := false
		switch v.Name {
		case "HostName":
			ok = !number && hostForm.MatchString(v.String)
		case "UserName":
			ok = !number && userForm.MatchString(v.String)
		case "PortNumber":
			ok = number && *v.Dword > 0 && *v.Dword < 65536
		case "Protocol":
			ok = kind == "putty" && !number && v.String == "ssh"
		case "Password":
			ok = kind == "winscp" && !number && hexForm.MatchString(v.String)
		case "FSProtocol":
			ok = kind == "winscp" && number && strconv.FormatInt(*v.Dword, 10) == "2"
		}
		if !ok {
			return false
		}
	}
	return true
}
