package listener

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A fake shell for research capture (Telnet): a small Linux host with a
// seeded file system (shellfs.go). It reads a line as a shell does (quotes,
// pipes, redirections, && and ||, variables, $(...)), answers the commands
// intruders run first (shellcmds.go) and records them; wget and curl say that
// the network cannot be reached and record the URL, which the manager's fetch
// worker may retrieve. What is written stays in memory until the connection
// ends. Nothing here touches the real host or the network.

const (
	shellDepth  = 4         // shells within shells
	shellSteps  = 200       // commands one line may run
	shellOutput = 32 << 10  // characters one line may print
	shellWrites = 64 << 10  // characters a connection may write to files
	shellFiles  = 128       // files it may make
	shellText   = 256 << 10 // characters one command hands the next
)

type fakeShell struct {
	host, user, cwd string
	fs              map[string]*shellFile
	vars            map[string]string
	typed           []string // this session's lines, for history
	nested          []string // the shells started inside this one, by name
	written, made   int
	changed         bool // its files are no longer as they were found (visitor.go)
	steps, status   int
	cron            string
	spilt           string // what a $(command) said is wrong: the terminal shows it
	began           time.Time
	s               *session
	p               *Persona
	// reply asks the manager's model for the output of a command the shell
	// does not know; nil without one (replies.go).
	reply func(command string) (string, bool)
}

func newShell(host string, s *session, p *Persona) *fakeShell {
	host = strings.ToLower(host)
	return &fakeShell{host: host, user: "root", cwd: "/root", began: time.Now(), s: s, p: p, fs: seedFiles(host, p),
		vars: map[string]string{"HOME": "/root", "USER": "root", "LOGNAME": "root", "SHELL": "/bin/bash", "PWD": "/root",
			"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "TERM": "xterm", "LANG": "C.UTF-8", "HOSTNAME": host}}
}

func (sh *fakeShell) prompt() string {
	if n := len(sh.nested); n > 0 && sh.nested[n-1] != "bash" {
		return "# "
	}
	at := sh.cwd
	if home := sh.home(); at == home || strings.HasPrefix(at, home+"/") {
		at = "~" + at[len(home):]
	}
	return fmt.Sprintf("%s@%s:%s%s ", sh.user, sh.host, at, map[bool]string{true: "#", false: "$"}[sh.user == "root"])
}

func (sh *fakeShell) home() string {
	if sh.user == "root" {
		return "/root"
	}
	return "/home/" + sh.user
}

// as makes the shell one of user, who is no more than that on this host.
func (sh *fakeShell) as(user string) {
	if user == "" || user == "root" {
		return
	}
	sh.user = user
	home := sh.home()
	sh.cwd = home
	for name, value := range map[string]string{"HOME": home, "USER": user, "LOGNAME": user, "PWD": home} {
		sh.vars[name] = value
	}
	if sh.fs[home] == nil {
		at := sh.p.LastLogin.AddDate(0, 0, -sh.p.UptimeDays)
		sh.fs[home] = &shellFile{dir: true, mode: 0o750, owner: user, at: at}
		if f := sh.fs["/etc/passwd"]; f != nil {
			one := *f
			one.data += fmt.Sprintf("%[1]s:x:1001:1001::%[2]s:/bin/bash\n", user, home)
			sh.fs["/etc/passwd"] = &one
		}
	}
	if sh.fs[home+"/.bash_history"] == nil {
		sh.fs[home+"/.bash_history"] = &shellFile{mode: 0o600, owner: user, at: sh.p.LastLogin,
			data: strings.Join(sh.p.stream("home/"+user).some(6, []string{"ls", "ls -la", "cd /srv", "df -h", "uptime", "exit", "tail -f /var/log/syslog", "cat notes.txt", "crontab -l", "top"}), "\n") + "\n"}
	}
	if sh.fs[home+"/notes.txt"] == nil {
		sh.fs[home+"/notes.txt"] = &shellFile{mode: 0o600, owner: user, at: sh.p.LastLogin.Add(-50 * time.Hour)}
	}
}

// may says whether the shell's user may read (4), write (2) or enter (1) f.
func (sh *fakeShell) may(f *shellFile, bit int) bool {
	switch {
	case f == nil || sh.user == "root":
		return true
	case f.owner == sh.user:
		return f.mode>>6&bit != 0
	}
	return f.mode&bit != 0
}

// reach says whether every folder on the way to name lets the user through.
func (sh *fakeShell) reaches(name string) bool {
	for dir := path.Dir(name); ; dir = path.Dir(dir) {
		if !sh.may(sh.fs[dir], 1) {
			return false
		}
		if dir == "/" || dir == "." {
			return true
		}
	}
}

func (sh *fakeShell) abs(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		p = sh.home() + p[1:]
	}
	if p == "" {
		return sh.cwd
	}
	if !strings.HasPrefix(p, "/") {
		p = path.Join(sh.cwd, p)
	}
	return path.Clean(p)
}

// run answers one command line; exit is true when the client asked to leave.
func (sh *fakeShell) run(line string) (out string, exit bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", false
	}
	sh.s.command(line)
	if len(sh.typed) < commandsMax {
		sh.typed = append(sh.typed, line)
	}
	sh.steps = 0
	text, exit := sh.line(line, 0)
	// What a command it does not know, or a script, would have fetched.
	for _, u := range urlsIn(line) {
		if !slices.ContainsFunc(sh.s.urls, func(have string) bool { return sameURL(have, u) }) {
			sh.s.url(u)
		}
	}
	if len(text) > shellOutput {
		text = text[:shellOutput]
	}
	return strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n"), exit
}

// sameURL says whether u, read from a line, is the address have a command of
// that line recorded already: the same, or have without what ends an address
// in a line ("http://h/a?x=1&y=2" is read up to the "&").
func sameURL(have, u string) bool {
	rest, ok := strings.CutPrefix(have, u)
	return ok && (rest == "" || rest == "/" || strings.ContainsRune(urlEnds, rune(rest[0])))
}

// line runs a line inside the shell and returns what it prints on the
// terminal.
func (sh *fakeShell) line(line string, depth int) (string, bool) {
	return sh.read(line, depth, nil)
}

// split is line for a shell inside another: what it prints and what it says
// is wrong are two streams, of which a pipe takes the first only.
func (sh *fakeShell) split(line string, depth int) (stdout, stderr string) {
	var errs strings.Builder
	stdout, _ = sh.read(line, depth, &errs)
	return stdout, errs.String()
}

func (sh *fakeShell) read(line string, depth int, errs *strings.Builder) (string, bool) {
	if depth > shellDepth {
		return "", false
	}
	tokens, bad := shellTokens(line)
	if bad != "" {
		sh.status = 2
		if errs != nil {
			errs.WriteString(bad)
			bad = ""
		}
		return bad, false
	}
	at := 0
	list := shellList(tokens, &at)
	return sh.do(list, "", depth, errs)
}

// --- Reading a line ---------------------------------------------------------------------------------------------

// shellPart is a piece of a word: how it was quoted decides what is expanded.
type shellPart struct {
	text string
	kind byte // 0 bare, '"' or '\''
}

// shellToken is a word (op empty) or an operator.
type shellToken struct {
	op    string
	parts []shellPart
}

func (t shellToken) bare() string {
	if t.op == "" && len(t.parts) == 1 && t.parts[0].kind == 0 {
		return t.parts[0].text
	}
	return ""
}

// assigns says whether the word sets a variable, when it stands first.
func (t shellToken) assigns() bool {
	return len(t.parts) > 0 && t.parts[0].kind == 0 && assignment.MatchString(t.parts[0].text)
}

// quoted is the word with nothing in it split at spaces.
func (t shellToken) quoted() shellToken {
	parts := slices.Clone(t.parts)
	for i := range parts {
		if parts[i].kind == 0 {
			parts[i].kind = '"'
		}
	}
	return shellToken{parts: parts}
}

// shellTokens splits a line; bad is what bash says of one that does not end.
func shellTokens(line string) (out []shellToken, bad string) {
	var word []shellPart
	var bare strings.Builder
	begun := false
	flush := func() {
		if bare.Len() > 0 {
			word = append(word, shellPart{bare.String(), 0})
			bare.Reset()
		}
	}
	end := func() {
		flush()
		if begun {
			out = append(out, shellToken{parts: word})
		}
		word, begun = nil, false
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		rest := line[i:]
		switch {
		case c == '\\' && i+1 < len(line):
			flush()
			word, begun = append(word, shellPart{line[i+1 : i+2], '\''}), true
			i++
		case c == '\'' || c == '"':
			j := i + 1
			var in strings.Builder
			for ; j < len(line) && line[j] != c; j++ {
				if c == '"' && line[j] == '\\' && j+1 < len(line) && strings.IndexByte("\"\\$`", line[j+1]) >= 0 {
					if line[j+1] == '$' || line[j+1] == '`' { // Not expanded: a part of its own.
						word = append(word, shellPart{bare.String(), 0}, shellPart{in.String(), '"'}, shellPart{line[j+1 : j+2], '\''})
						bare.Reset()
						in.Reset()
					} else {
						in.WriteByte(line[j+1])
					}
					j++
					continue
				}
				in.WriteByte(line[j])
			}
			if j >= len(line) {
				return nil, fmt.Sprintf("bash: unexpected EOF while looking for matching `%c'\n", c)
			}
			flush()
			word, begun = append(word, shellPart{in.String(), c}), true
			i = j
		case strings.HasPrefix(rest, "$("), c == '`':
			j, level := i+1, 1
			if c == '$' {
				for j++; j < len(line); j++ {
					if line[j] == '(' {
						level++
					} else if line[j] == ')' {
						if level--; level == 0 {
							break
						}
					}
				}
			} else {
				for ; j < len(line) && line[j] != '`'; j++ {
				}
			}
			bare.WriteString(line[i:min(j+1, len(line))])
			begun, i = true, j
		case c == ' ' || c == '\t':
			end()
		case c == '#' && !begun:
			end()
			return out, ""
		case strings.IndexByte(";&|<>()\n", c) >= 0:
			if d := bare.String(); (c == '>' || c == '<') && len(word) == 0 && (d == "1" || d == "2" || d == "0") {
				bare.Reset()
				begun = false
				c, rest = d[0], d+rest
			}
			end()
			for _, op := range []string{"2>&1", "1>&2", ">&2", "&>>", "&>", "2>>", "1>>", ">>", "2>", "1>", "0<", "<<<", "<<", "&&", "||", ";;", ";", "&",
				"|", "<", ">", "(", ")", "\n"} {
				if strings.HasPrefix(rest, op) {
					out = append(out, shellToken{op: op})
					i += len(op) - 1
					if c >= '0' && c <= '2' { // The digit was read before.
						i--
					}
					break
				}
			}
		default:
			bare.WriteByte(c)
			begun = true
		}
	}
	end()
	return out, ""
}

// shellCommand is words with redirections, or a (group).
type shellCommand struct {
	words []shellToken
	group []shellPipe
	redir []shellRedir
}

type shellRedir struct {
	op string
	to shellToken
}

// shellPipe is commands joined by pipes, and what follows them: && || ; or &.
type shellPipe struct {
	commands []shellCommand
	then     string
}

func shellList(tokens []shellToken, at *int) (list []shellPipe) {
	var pipe shellPipe
	var one shellCommand
	next := func() {
		if len(one.words) > 0 || one.group != nil || len(one.redir) > 0 {
			pipe.commands = append(pipe.commands, one)
		}
		one = shellCommand{}
	}
	for ; *at < len(tokens); *at++ {
		t := tokens[*at]
		switch t.op {
		case "":
			one.words = append(one.words, t)
		case "|":
			next()
		case "(":
			*at++
			one.group = append(shellList(tokens, at), shellPipe{})
		case ")":
			next()
			if len(pipe.commands) > 0 {
				list = append(list, pipe)
			}
			return list
		case "&&", "||", ";", "&", ";;", "\n":
			next()
			pipe.then = t.op
			if len(pipe.commands) > 0 {
				list = append(list, pipe)
			}
			pipe = shellPipe{}
		case "2>&1", "1>&2", ">&2":
			one.redir = append(one.redir, shellRedir{op: t.op})
		default:
			r := shellRedir{op: t.op}
			if *at+1 < len(tokens) && tokens[*at+1].op == "" {
				*at++
				r.to = tokens[*at]
			}
			one.redir = append(one.redir, r)
		}
	}
	next()
	if len(pipe.commands) > 0 {
		list = append(list, pipe)
	}
	return list
}

// --- Running it -------------------------------------------------------------------------------------------------

// do runs a list and returns what it prints: with errs, its errors go there;
// without, they stand where a terminal shows them.
func (sh *fakeShell) do(list []shellPipe, stdin string, depth int, errs *strings.Builder) (string, bool) {
	var out strings.Builder
	if errs == nil {
		errs = &out
	}
	skip := false
	for _, p := range list {
		if !skip {
			in := stdin
			for i, c := range p.commands {
				stdout, stderr, exit := sh.command(c, in, depth)
				errs.WriteString(stderr)
				if exit {
					return out.String(), true
				}
				if in = stdout; i == len(p.commands)-1 {
					out.WriteString(stdout)
				}
			}
		}
		skip = p.then == "&&" && sh.status != 0 || p.then == "||" && sh.status == 0
		if out.Len() > shellOutput || errs.Len() > shellOutput {
			break
		}
	}
	return out.String(), false
}

// shellNoise are words a script puts before a command: it is run once.
var shellNoise = map[string]bool{"if": true, "then": true, "else": true, "elif": true, "fi": true, "while": true, "until": true,
	"do": true, "done": true, "!": true, "{": true, "}": true, "time": true, "exec": true, "command": true, "builtin": true,
	"nohup": true, "sudo": true, "setsid": true, "env": true, "nice": true, "ionice": true, "stdbuf": true}

func (sh *fakeShell) command(c shellCommand, stdin string, depth int) (stdout, stderr string, exit bool) {
	if sh.steps++; sh.steps > shellSteps {
		return "", "", false
	}
	sh.moves()
	for _, r := range c.redir {
		if r.op == "<" || r.op == "0<" {
			name := strings.Join(sh.expand(r.to, depth), " ")
			f := sh.fs[sh.abs(name)]
			if f == nil {
				sh.status = 1
				return "", "bash: " + name + ": No such file or directory\n", false
			}
			stdin = f.data
		} else if r.op == "<<<" {
			stdin = strings.Join(sh.expand(r.to, depth), " ") + "\n"
		}
	}
	if c.group != nil {
		cwd := sh.cwd
		var errs strings.Builder
		stdout, _ = sh.do(c.group, stdin, depth+1, &errs)
		sh.cwd, stderr = cwd, errs.String()
	} else {
		var args []string
		naming := true
		for _, w := range c.words {
			if naming = naming && w.assigns(); naming {
				w = w.quoted() // name=$(some words) is one word.
			}
			args = append(args, sh.expand(w, depth)...)
		}
		stdout, stderr, exit = sh.start(args, stdin, depth)
	}
	stdout, stderr = clip(stdout, shellText), clip(stderr, shellText)
	for _, r := range c.redir {
		into := func(text string) string {
			name := strings.Join(sh.expand(r.to, depth), " ")
			if err := sh.write(sh.abs(name), text, strings.HasSuffix(r.op, ">>")); err != "" {
				sh.status = 1
				return "bash: " + name + ": " + err + "\n"
			}
			return ""
		}
		switch r.op {
		case ">", ">>", "1>", "1>>":
			stderr += into(stdout)
			stdout = ""
		case "2>", "2>>":
			stderr = into(stderr)
		case "&>", "&>>":
			stderr = into(stdout + stderr)
			stdout = ""
		case "2>&1":
			stdout, stderr = stderr+stdout, ""
		case "1>&2", ">&2":
			stdout, stderr = "", stderr+stdout
		}
	}
	stderr, sh.spilt = sh.spilt+stderr, ""
	return
}

func clip(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}

var assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// start runs one command with its arguments.
func (sh *fakeShell) start(args []string, stdin string, depth int) (stdout, stderr string, exit bool) {
	for len(args) > 0 {
		if assignment.MatchString(args[0]) {
			name, value, _ := strings.Cut(args[0], "=")
			if len(sh.vars) < 256 {
				sh.vars[name] = clip(value, 4096)
			}
			args = args[1:]
			sh.status = 0
			continue
		}
		if !shellNoise[args[0]] || len(args) == 1 && args[0] == "env" {
			break
		}
		if args[0] == "sudo" && sh.user != "root" {
			sh.status = 1
			return "", sh.user + " is not in the sudoers file.\n", false
		}
		for args = args[1:]; len(args) > 0 && strings.HasPrefix(args[0], "-") && len(args[0]) > 1; {
			args = args[1:] // Options of nohup, sudo and the like.
		}
	}
	if len(args) == 0 {
		return "", "", false
	}
	name := args[0]
	if name == "for" {
		if len(args) > 3 && args[2] == "in" {
			sh.vars[args[1]] = args[3]
		}
		return "", "", false
	}
	if strings.Contains(name, "/") {
		at := sh.abs(name)
		f := sh.fs[at]
		switch {
		case f == nil:
			sh.status = 127
			return "", "bash: " + name + ": No such file or directory\n", false
		case f.dir:
			sh.status = 126
			return "", "bash: " + name + ": Is a directory\n", false
		case !f.program:
			if f.mode&0o111 == 0 {
				sh.status = 126
				return "", "bash: " + name + ": Permission denied\n", false
			}
			if strings.HasPrefix(f.data, "\x7fELF") || strings.ContainsRune(f.data, 0) {
				sh.status = 126
				return "", "bash: " + name + ": cannot execute binary file: Exec format error\n", false
			}
			out, errs := sh.split(strings.TrimPrefix(f.data, "#!/bin/sh"), depth+1)
			return out, errs, false
		}
		name = path.Base(at)
	}
	sh.status = 0
	if name == "exit" || name == "logout" || name == "quit" && len(sh.nested) == 0 {
		if n := len(sh.nested); n > 0 {
			sh.nested = sh.nested[:n-1]
			return "", "", false
		}
		return "", "", true
	}
	if known, ok := shellCommands[name]; ok {
		stdout, stderr = known(sh, append([]string{name}, args[1:]...), stdin, depth)
		return stdout, stderr, false
	}
	if sh.reply != nil && depth == 0 {
		if out, ok := sh.reply(strings.Join(args, " ")); ok {
			if out = strings.ReplaceAll(out, "\r\n", "\n"); !strings.HasSuffix(out, "\n") {
				out += "\n"
			}
			return out, "", false
		}
	}
	sh.status = 127
	return "", "bash: " + printable([]byte(name), 64) + ": command not found\n", false
}

var variable = regexp.MustCompile(`\$(\{[A-Za-z0-9_?#!@*$-]+\}|[A-Za-z_][A-Za-z0-9_]*|[0-9?$#!@*-])`)

// expand is a word's arguments: variables and $(...) replaced, and a bare
// part split at spaces.
func (sh *fakeShell) expand(t shellToken, depth int) []string {
	var out []string
	cur, begun := "", false
	for _, part := range t.parts {
		if part.kind == '\'' {
			cur, begun = cur+part.text, true
			continue
		}
		text := part.text
		if strings.ContainsAny(text, "$`") {
			text = sh.substitute(text, depth)
		}
		if part.kind == '"' {
			cur, begun = cur+text, true
			continue
		}
		if text == part.text {
			cur, begun = cur+text, begun || text != ""
			continue
		}
		fields := strings.Fields(text)
		for i, f := range fields {
			if i > 0 {
				out = append(out, cur)
				cur = ""
			}
			cur, begun = cur+f, true
		}
	}
	if begun {
		out = append(out, cur)
	}
	if len(t.parts) == 1 && t.parts[0].kind == 0 && len(out) == 1 && strings.ContainsAny(out[0], "*?") {
		if found := sh.glob(out[0]); len(found) > 0 {
			return found
		}
	}
	return out
}

func (sh *fakeShell) substitute(text string, depth int) string {
	var out strings.Builder
	for len(text) > 0 && out.Len() < shellText {
		i := strings.IndexAny(text, "$`")
		if i < 0 {
			break
		}
		out.WriteString(text[:i])
		text = text[i:]
		inner, rest, ok := "", "", false
		if strings.HasPrefix(text, "$((") {
			if j := strings.Index(text, "))"); j > 0 {
				out.WriteString(shellSum(text[3:j]))
				text = text[j+2:]
				continue
			}
		}
		if strings.HasPrefix(text, "$(") && strings.Contains(text, ")") {
			j := strings.LastIndexByte(text, ')')
			inner, rest, ok = text[2:j], text[j+1:], true
		} else if text[0] == '`' {
			inner, rest, ok = strings.Cut(text[1:], "`")
		}
		if ok {
			said, errs := sh.split(inner, depth+1)
			sh.spilt = clip(sh.spilt+errs, shellText)
			out.WriteString(strings.TrimRight(said, "\n"))
			text = rest
			continue
		}
		m := variable.FindString(text)
		if m == "" || !strings.HasPrefix(text, m) {
			out.WriteByte(text[0])
			text = text[1:]
			continue
		}
		switch name := strings.Trim(m[1:], "{}"); name {
		case "?":
			out.WriteString(strconv.Itoa(sh.status))
		case "$":
			out.WriteString(strconv.Itoa(sh.p.PIDs[2]))
		case "0":
			out.WriteString("-bash")
		case "RANDOM":
			out.WriteString(strconv.Itoa(int(time.Now().UnixNano() / 1000 % 32768)))
		case "PWD":
			out.WriteString(sh.cwd)
		default:
			out.WriteString(sh.vars[name])
		}
		text = text[len(m):]
	}
	return out.String() + text
}

var sumOf = regexp.MustCompile(`^\s*(-?\d{1,9})\s*(?:([-+*/%])\s*(-?\d{1,9})\s*)?$`)

// shellSum is $((a op b)): how some scripts tell a shell from a decoy.
func shellSum(text string) string {
	m := sumOf.FindStringSubmatch(text)
	if m == nil {
		return "0"
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[3])
	switch m[2] {
	case "+":
		a += b
	case "-":
		a -= b
	case "*":
		a *= b
	case "/", "%":
		if b == 0 {
			return ""
		}
		if m[2] == "/" {
			a /= b
		} else {
			a %= b
		}
	}
	return strconv.Itoa(a)
}
