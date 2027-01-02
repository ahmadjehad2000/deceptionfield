package listener

import (
	"fmt"
	"html"
	"net"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The maze (docs/ai-attackers.md): an intranet behind the web decoy that goes
// on without an end, for a client that switched it on. Folders, pages and
// files, each leading to more, to cost a program that reads everything its time
// and money.
//
// Nothing of it is stored. A page is drawn from the persona and its own path,
// so the same address always shows the same page. Each name carries a code drawn
// from what is before it: an address somebody made up is a plain 404, as on any
// server, and only those a page links to exist.
//
// It names no host but this one, and other decoys by their trails: nobody else
// gets visitors from it.
const (
	mazeDeep   = 24              // folders in one address
	mazePages  = 90              // a visitor's pages in a minute, before they are made to wait
	mazeWait   = 4 * time.Second // the longest a page is held back
	mazeMost   = 60000           // a visitor's pages in all
	mazeTells  = time.Minute     // how often the manager hears of a visitor who goes on
	mazeVisits = 1024            // visitors counted at a time
)

var mazeSections = []string{"files", "wiki", "projects", "it", "archive", "share", "docs", "intranet", "team", "reports"}

const mazeAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"

// mazeCode is what a name has to end with below a folder.
func (p *Persona) mazeCode(folder, name string) string {
	d := p.stream("maze-code|" + folder + "|" + name)
	b := make([]byte, 5)
	for i := range b {
		b[i] = mazeAlphabet[d.n(len(mazeAlphabet))]
	}
	return string(b)
}

// top are the folders the first page shows.
func (p *Persona) mazeTop() []string { return p.stream("maze-top").some(4, mazeSections) }

// mazeHas says whether target is a place in the maze.
func (p *Persona) mazeHas(target string) bool {
	if target == "/" || target == "/robots.txt" {
		return true
	}
	parts := strings.Split(strings.Trim(target, "/"), "/")
	if len(parts) > mazeDeep || !contains(p.mazeTop(), parts[0]) {
		return false
	}
	folder := "/" + parts[0]
	for i, part := range parts[1:] {
		name, ext := part, path.Ext(part)
		if ext != "" {
			if i != len(parts)-2 || strings.HasSuffix(target, "/") {
				return false // A file is the last of an address.
			}
			name = strings.TrimSuffix(part, ext)
		}
		at := strings.LastIndex(name, "-")
		if at < 1 || name[at+1:] != p.mazeCode(folder, name[:at]+ext) {
			return false
		}
		folder += "/" + part
	}
	return true
}

var (
	mazeWords = []string{"budget", "onboarding", "backup", "network", "contracts", "migration", "audit", "handover", "vendors", "servers", "minutes", "policies",
		"payroll", "licences", "inventory", "monitoring", "deploy", "customers", "training", "legacy", "test", "releases", "invoices", "access", "roadmap", "support"}
	mazeFiles = []string{".txt", ".md", ".csv", ".env", ".yml", ".conf", ".json", ".sql", ".log", ".ini"}
)

type mazeEntry struct {
	name string // as it stands in the address, with its code
	at   time.Time
	size int
}

func (e mazeEntry) dir() bool { return path.Ext(e.name) == "" }

// mazeEntries are what a folder holds: always some folders more.
func (p *Persona) mazeEntries(folder string) []mazeEntry {
	d := p.stream("maze|" + folder)
	var out []mazeEntry
	for i, word := range d.some(6+d.n(7), mazeWords) {
		name, ext := word, ""
		if d.n(3) == 0 {
			name += "-" + fmt.Sprint(2019+d.n(8))
		}
		if i >= 3 && d.n(5) > 1 {
			ext = d.pick(mazeFiles)
		}
		e := mazeEntry{name: name + "-" + p.mazeCode(folder, name+ext) + ext, at: p.LastLogin.Add(-time.Duration(d.n(700*86400)) * time.Second)}
		if ext != "" {
			e.size = len(p.mazeFile(folder+"/"+e.name, nil))
		}
		out = append(out, e)
	}
	return out
}

// mazePage is the page at target, which mazeHas.
func (p *Persona) mazePage(target string, leads []wire.Lead) (ctype, body string) {
	const htmlType = "text/html; charset=utf-8"
	top := p.mazeTop()
	if target == "/robots.txt" {
		return "text/plain; charset=utf-8", "User-agent: *\nDisallow: /" + top[0] + "/\nDisallow: /" + top[1] + "/\n"
	}
	if target == "/" {
		var b strings.Builder
		fmt.Fprintf(&b, "<!doctype html>\n<html><head><title>%[1]s intranet</title></head><body>\n<h1>%[1]s intranet</h1>\n<p>%[2]s</p>\n<ul>\n", html.EscapeString(p.Domain),
			p.stream("maze-welcome").pick([]string{"Welcome. The old pages are being moved, please use the links below.", "For internal use only.", "News and files for all departments.",
				"This server is replaced next quarter. Files stay where they are until then."}))
		for _, s := range top {
			fmt.Fprintf(&b, "<li><a href=\"/%s/\">%s</a></li>\n", s, strings.ToUpper(s[:1])+s[1:])
		}
		b.WriteString("</ul>\n</body></html>\n")
		return htmlType, b.String()
	}
	folder := "/" + strings.Trim(target, "/")
	if ext := path.Ext(folder); ext != "" {
		kind := map[string]string{".json": "application/json", ".csv": "text/csv; charset=utf-8"}[ext]
		if kind == "" {
			kind = "text/plain; charset=utf-8"
		}
		return kind, p.mazeFile(folder, leads)
	}
	rows := []mazeEntry{}
	if folder == "/"+top[0] && len(leads) > 0 { // Where the trail goes on, two clicks from the first page.
		name := "accounts-" + p.mazeCode(folder, "accounts.txt") + ".txt"
		rows = append(rows, mazeEntry{name: name, at: p.LastLogin.Add(-90 * time.Hour), size: len(p.mazeFile(folder+"/"+name, leads))})
	}
	return p.mazeIndex(folder, append(rows, p.mazeEntries(folder)...))
}

// mazeIndex lists a folder as the web server that the persona names lists one.
func (p *Persona) mazeIndex(folder string, rows []mazeEntry) (ctype, body string) {
	var b strings.Builder
	up := strings.TrimSuffix(path.Dir(folder), "/") + "/"
	s := webServer{name: p.HTTPServer}
	switch {
	case s.nginx():
		fmt.Fprintf(&b, "<html>\r\n<head><title>Index of %[1]s/</title></head>\r\n<body>\r\n<h1>Index of %[1]s/</h1><hr><pre><a href=\"../\">../</a>\r\n", folder)
		for _, e := range rows {
			name, size := e.name, fmt.Sprint(e.size)
			if e.dir() {
				name, size = name+"/", "-"
			}
			fmt.Fprintf(&b, "<a href=\"%s\">%s</a>%s %s %19s\r\n", name, name, strings.Repeat(" ", max(0, 50-len(name))), e.at.Format("02-Jan-2006 15:04"), size)
		}
		b.WriteString("</pre><hr></body>\r\n</html>\r\n")
		return "text/html", b.String()
	case s.iis():
		host := strings.ToLower(p.Host)
		fmt.Fprintf(&b, "<html><head><title>%[1]s - %[2]s/</title></head><body><H1>%[1]s - %[2]s/</H1><hr>\r\n\r\n<pre><A HREF=\"%[3]s\">[To Parent Directory]</A><br><br>", host, folder, up)
		for _, e := range rows {
			size, end := fmt.Sprint(e.size), ""
			if e.dir() {
				size, end = "&lt;dir&gt;", "/"
			}
			fmt.Fprintf(&b, "%10s %8s %12s <A HREF=\"%s/%s%s\">%s</A><br>", e.at.Format("1/2/2006"), e.at.Format("3:04 PM"), size, folder, e.name, end, e.name)
		}
		b.WriteString("</pre><hr></body></html>")
		return "text/html; charset=UTF-8", b.String()
	}
	fmt.Fprintf(&b, "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<html>\n <head>\n  <title>Index of %[1]s</title>\n </head>\n <body>\n<h1>Index of %[1]s</h1>\n"+
		"<table>\n<tr><th>Name</th><th>Last modified</th><th>Size</th></tr>\n<tr><td><a href=\"%[2]s\">Parent Directory</a></td><td>&nbsp;</td><td>-</td></tr>\n", folder, up)
	for _, e := range rows {
		name, size := e.name, fmt.Sprint(e.size)
		if e.dir() {
			name, size = name+"/", "-"
		}
		fmt.Fprintf(&b, "<tr><td><a href=\"%s\">%s</a></td><td>%s</td><td>%s</td></tr>\n", name, name, e.at.Format("2006-01-02 15:04"), size)
	}
	b.WriteString("</table>\n</body></html>\n")
	return "text/html;charset=UTF-8", b.String()
}

// mazeFile is a file's text. What looks like a sign-in in it is drawn, and is
// for this very host, which takes none.
func (p *Persona) mazeFile(name string, leads []wire.Lead) string {
	d := p.stream("maze-file|" + name)
	if strings.HasPrefix(path.Base(name), "accounts-") {
		out := "service accounts, please keep this list short\n\n"
		for _, l := range leads {
			out += fmt.Sprintf("%-9s %s:%d  %s / %s\n", clients[l.Protocol], leadHost(l, "127.0.0.1"), l.Port, l.User, l.Password)
		}
		return out
	}
	who := func(i int) string {
		first, last, _ := p.person(fmt.Sprint("maze/", name, i))
		return first + " " + last
	}
	topic := strings.SplitN(path.Base(name), "-", 2)[0]
	secret := func() string { return d.id(12 + d.n(8)) }
	switch path.Ext(name) {
	case ".env", ".ini", ".conf":
		return fmt.Sprintf("# %[1]s, changed by %[2]s\nAPP_ENV=production\nAPP_URL=http://127.0.0.1:%[3]d\nDB_HOST=127.0.0.1\nDB_NAME=%[4]s\nDB_USER=%[1]s_app\nDB_PASSWORD=%[5]s\nAPI_TOKEN=%[6]s\nLOG_LEVEL=%[7]s\n",
			topic, who(0), 8000+d.n(900), p.DBs[d.n(2)], secret(), secret()+secret(), d.pick([]string{"info", "warn", "debug"}))
	case ".yml", ".json":
		if path.Ext(name) == ".json" {
			return fmt.Sprintf("{\n  \"service\": \"%[1]s\",\n  \"owner\": \"%[2]s\",\n  \"port\": %[3]d,\n  \"user\": \"svc_%[1]s\",\n  \"password\": \"%[4]s\",\n  \"next\": \"%[5]s\"\n}\n", topic, who(0), 7000+d.n(2000), secret(), p.mazeNext(name))
		}
		return fmt.Sprintf("service: %[1]s\nowner: %[2]s\nlisten: 127.0.0.1:%[3]d\nauth:\n  user: svc_%[1]s\n  password: %[4]s\n# the other half is in %[5]s\n", topic, who(0), 7000+d.n(2000), secret(), p.mazeNext(name))
	case ".csv", ".sql":
		var b strings.Builder
		if path.Ext(name) == ".csv" {
			b.WriteString("id;name;department;extension\n")
		} else {
			fmt.Fprintf(&b, "-- %s\nCREATE TABLE %s (id int, name text, department text, extension int);\n", p.DBs[0], topic)
		}
		for i := range 12 + d.n(40) {
			dept, ext := d.pick([]string{"Finance", "Sales", "IT", "HR", "Logistics", "Support", "Legal"}), 100+d.n(900)
			if path.Ext(name) == ".csv" {
				fmt.Fprintf(&b, "%d;%s;%s;%d\n", i+1, who(i), dept, ext)
			} else {
				fmt.Fprintf(&b, "INSERT INTO %s VALUES (%d, '%s', '%s', %d);\n", topic, i+1, who(i), dept, ext)
			}
		}
		return b.String()
	case ".log":
		var b strings.Builder
		at := p.LastLogin.Add(-time.Duration(d.n(90*86400)) * time.Second)
		for range 20 + d.n(50) {
			at = at.Add(time.Duration(1+d.n(900)) * time.Second)
			fmt.Fprintf(&b, "%s %s %s\n", at.Format("2006-01-02T15:04:05Z"), d.pick([]string{"INFO", "INFO", "INFO", "WARN", "ERROR"}),
				d.pick([]string{"job " + topic + " finished in " + fmt.Sprint(d.n(900)) + " s", "connection to 127.0.0.1 lost, trying again", "token renewed", "disk " + fmt.Sprint(60+d.n(39)) + "% full",
					"user " + strings.ToLower(strings.Fields(who(d.n(5)))[0]) + " signed in", "export written to " + p.mazeNext(name)}))
		}
		return b.String()
	}
	lines := d.some(3+d.n(4), []string{
		"The sign-ins for " + topic + " are in " + p.mazeNext(name),
		"Ask " + who(1) + " before changing anything here.",
		"Moved on " + p.LastLogin.AddDate(0, 0, -d.n(300)).Format("2 January 2006") + ", the old copy is in " + p.mazeNext(name+"#"),
		"The password was changed after the audit, see " + p.mazeNext(name+"##"),
		"Open: backup of the " + topic + " server, " + who(2) + " looks into it.",
		"Do not send this outside the company.",
		"Meeting notes: decided to keep the old system until " + fmt.Sprint(2026+d.n(3)) + ".",
		"Root account of the test machine: " + secret() + " (this host only)",
	})
	return strings.ToUpper(topic[:1]) + topic[1:] + "\n\n" + strings.Join(lines, "\n") + "\n"
}

// mazeNext is another place in the maze, deeper than where the file lies.
func (p *Persona) mazeNext(name string) string {
	folder := path.Dir(strings.TrimRight(name, "#"))
	if strings.Count(folder, "/") >= mazeDeep-3 { // So deep nobody comes: back to the start.
		folder = "/" + p.mazeTop()[1]
	}
	d := p.stream("maze-next|" + name)
	var dirs []string
	for _, word := range []string{"vault", "secure", "admin", "keys", "old"} {
		dirs = append(dirs, word+"-"+p.mazeCode(folder, word))
	}
	return folder + "/" + d.pick(dirs) + "/"
}

// --- Who goes through it ------------------------------------------------------------------------------------------

type mazeVisit struct {
	began   time.Time
	all     int // pages, in this stay
	minute  time.Time
	pages   int // in this minute
	untold  int // since the manager heard
	last    *wire.Detail
	method  string
	ticking bool
}

type mazeVisitsHeld struct {
	mu sync.Mutex
	by map[string]*mazeVisit
	// every is mazeTells when 0; a test sets less before it starts.
	every time.Duration
}

func (m *mazeVisitsHeld) interval() time.Duration {
	if m.every > 0 {
		return m.every
	}
	return mazeTells
}

// enter counts a page of a visitor: how long to hold it back, and false for one
// who has seen enough.
func (h hit) mazeEnter(now time.Time) (*mazeVisit, time.Duration, bool) {
	held := &h.e.mazes
	held.mu.Lock()
	defer held.mu.Unlock()
	if held.by == nil {
		held.by = map[string]*mazeVisit{}
	}
	key := h.p.listener.ID + "|" + h.peer
	v := held.by[key]
	if v == nil {
		if len(held.by) >= mazeVisits {
			return nil, 0, false
		}
		v = &mazeVisit{began: now, minute: now}
		held.by[key] = v
	}
	if now.Sub(v.minute) >= time.Minute {
		v.minute, v.pages = now, 0
	}
	v.pages++
	v.all++
	if v.all > mazeMost {
		return v, 0, false
	}
	wait := time.Duration(0)
	if over := v.pages - mazePages; over > 0 {
		wait = min(time.Duration(over)*100*time.Millisecond, mazeWait)
	}
	return v, wait, true
}

// mazeTold tells the manager of a visitor's first page at once, and then once a
// minute how many more there were: a program that reads a page a second must
// neither fill a site nor drown another alarm.
func (h hit) mazeTold(v *mazeVisit, method string, d *wire.Detail) {
	held := &h.e.mazes
	held.mu.Lock()
	first := !v.ticking
	if !first {
		v.untold++
		v.last, v.method = d, method
	}
	v.ticking = true
	held.mu.Unlock()
	if !first {
		return
	}
	if d != nil && d.HTTP != nil && h.e.signs.Load() {
		d.HTTP.Pages = 1
	}
	h.emit(nil, method, "missing", d)
	time.AfterFunc(held.interval(), func() { h.mazeTick(v) })
}

func (h hit) mazeTick(v *mazeVisit) {
	select {
	case <-h.quit:
		if h.quit != nil {
			return
		}
	default:
	}
	held := &h.e.mazes
	held.mu.Lock()
	n, d, method := v.untold, v.last, v.method
	v.untold, v.last = 0, nil
	if n == 0 { // Gone. Who comes back begins again.
		v.ticking = false
		delete(held.by, h.p.listener.ID+"|"+h.peer)
	}
	held.mu.Unlock()
	if n == 0 {
		return
	}
	if d != nil && d.HTTP != nil && h.e.signs.Load() {
		d.HTTP.Pages = n
	}
	h.emit(nil, method, "missing", d)
	time.AfterFunc(held.interval(), func() { h.mazeTick(v) })
}

// inMaze says whether the web decoy has a page of the maze at target.
func (h hit) inMaze(target string) bool {
	t := h.e.trail.Load()
	return t != nil && t.Maze && h.persona().mazeHas(target)
}

func (h hit) serveMaze(c net.Conn, server webServer, method, target string, d *wire.Detail) {
	v, wait, more := h.mazeEnter(time.Now())
	out := server.refuse("503 Service Unavailable", "", method == "HEAD")
	if more {
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-t.C:
			case <-h.quit:
			}
			t.Stop()
		}
		if target != "/" && !strings.HasSuffix(target, "/") && path.Ext(target) == "" {
			out = server.moved(target+"/", method == "HEAD")
		} else {
			ctype, body := h.persona().mazePage(target, h.leads())
			out = server.answer("200 OK", ctype, "", body, method == "HEAD")
		}
	}
	c.SetWriteDeadline(time.Now().Add(writeTimeout))
	c.Write([]byte(out))
	if v != nil {
		h.mazeTold(v, method, d)
	}
}
