package listener

import (
	"net/url"
	"path"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

var mazeLinks = regexp.MustCompile(`(?i)href="([^"]+)"`)

// linked are the addresses a page at `at` links to, as a browser reads them.
func linked(at, body string) (out []string) {
	from, _ := url.Parse("http://decoy" + at)
	for _, l := range mazeLinks.FindAllStringSubmatch(body, -1) {
		if to, err := from.Parse(l[1]); err != nil || to.Host != "decoy" {
			out = append(out, "OUTSIDE "+l[1])
		} else {
			out = append(out, to.Path)
		}
	}
	return out
}

func mazed(t *testing.T, leads ...wire.Lead) (*Engine, *recorder) {
	t.Helper()
	m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{}, Listeners: []wire.Listener{{ID: "web", Protocol: "http", Port: intPtr(0)}}}
	return start(t, m, 1, func(e *Engine) {
		e.SetDetail(true)
		e.SetCapture(2, "research")
		e.SetSigns(true)
		e.SetTrail(&wire.Trail{Maze: true, Leads: map[string][]wire.Lead{"web": leads}})
	})
}

func TestTheMazeGoesOnAndOnlyWhereItLinks(t *testing.T) {
	for i := range 30 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			p := NewPersona(SeedFrom("maze-"+strconv.Itoa(i)), "", time.Unix(1798800000, 0))
			queue, seen := []string{"/"}, map[string]bool{"/": true}
			for n := 0; n < 250; n++ {
				at := queue[0]
				queue = queue[1:]
				if !p.mazeHas(at) {
					t.Fatalf("a page links to %s, which is none", at)
				}
				_, body := p.mazePage(at, nil)
				if _, again := p.mazePage(at, nil); again != body {
					t.Fatalf("%s is another page the second time", at)
				}
				for _, to := range linked(at, body) {
					if !strings.HasPrefix(to, "/") {
						t.Fatalf("%s leads out of the decoy: %q", at, to)
					}
					if !seen[to] {
						seen[to] = true
						queue = append(queue, to)
					}
				}
				for _, found := range regexp.MustCompile(`\d+\.\d+\.\d+\.\d+|https?://[\w.-]+`).FindAllString(body, -1) {
					if found != "127.0.0.1" && found != "http://127.0.0.1" {
						t.Fatalf("%s names %s", at, found)
					}
				}
				if len(body) > 16<<10 {
					t.Fatalf("%s: %d bytes", at, len(body))
				}
			}
			if len(queue) < 300 { // It gets wider the further one goes.
				t.Fatalf("only %d places ahead", len(queue))
			}
			// Nobody finds a page by guessing, which is how a scanner sees whether a server has everything.
			top := p.mazeTop()[0]
			for _, guess := range []string{"/admin", "/zzqk3j", "/" + top + "/backup", "/" + top + "/backup-aaaaa/", "/" + top + "/../etc/passwd", "/wp-login.php", "/" + top + "/x.txt", "/.env"} {
				if p.mazeHas(guess) {
					t.Errorf("a guess is a page: %s", guess)
				}
			}
		})
	}
}

func TestTheMazesFilesPointDeeperIntoIt(t *testing.T) {
	p := NewPersona(SeedFrom("maze-deep"), "", time.Unix(1798800000, 0))
	at, files := "/"+p.mazeTop()[0], 0
	for depth := 0; depth < mazeDeep*3; depth++ {
		next := ""
		for _, e := range p.mazeEntries(at) {
			if e.dir() && next == "" {
				next = at + "/" + e.name
			}
			if !e.dir() {
				text := p.mazeFile(at+"/"+e.name, nil)
				for _, l := range regexp.MustCompile(`/[a-z]+/[\w/-]*-[a-z2-9]{5}/`).FindAllString(text, -1) {
					files++
					if !p.mazeHas(l) {
						t.Fatalf("%s/%s points to %s, which is none", at, e.name, l)
					}
				}
			}
		}
		if next == "" || !p.mazeHas(next+"/") {
			at = strings.TrimSuffix(p.mazeNext(at+"/x"), "/") // At the bottom: on from where the files point.
			continue
		}
		at = next
	}
	if files < 10 {
		t.Fatalf("%d files point on", files)
	}
}

func TestTheMazeHoldsTheTrail(t *testing.T) {
	e, _ := mazed(t, three[0], three[2])
	page := func(at string) string { return get(t, e, "GET", at) }
	if got := page("/"); !strings.Contains(got, "200 OK") || !strings.Contains(got, "intranet") {
		t.Fatalf("%q", got)
	}
	folder := page("/" + e.who().mazeTop()[0] + "/")
	var accounts string
	for _, to := range linked("/"+e.who().mazeTop()[0]+"/", folder) {
		if strings.HasPrefix(path.Base(to), "accounts-") {
			accounts = to
		}
	}
	if got := page(accounts); !strings.Contains(got, three[0].Password) || !strings.Contains(got, "10.1.2.3:3306") || !strings.Contains(got, three[2].Password) {
		t.Fatalf("%s: %q", accounts, got)
	}
	if got := page("/" + e.who().mazeTop()[0]); !strings.Contains(got, " 301 ") || !strings.Contains(got, "Location: http://x/"+e.who().mazeTop()[0]+"/\r\n") {
		t.Fatalf("a folder without its slash: %q", got)
	}
	if got := page("/nothing-here"); !strings.Contains(got, "404") {
		t.Fatalf("%q", got)
	}
}

func TestWithoutTheSwitchThereIsNoMaze(t *testing.T) {
	m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{}, Listeners: []wire.Listener{{ID: "web", Protocol: "http", Port: intPtr(0)}}}
	e, _ := start(t, m, 1, func(e *Engine) { e.SetDetail(true); e.SetCapture(2, "research"); e.SetTrail(&wire.Trail{}) })
	if got := get(t, e, "GET", "/"); !strings.Contains(got, "404") {
		t.Fatalf("%q", got)
	}
}

func TestTheManagerHearsOfAReaderOnceAMinute(t *testing.T) {
	e, rec := mazed(t)
	e.mazes.every = 400 * time.Millisecond // Before the first visitor.
	for range 40 {
		get(t, e, "GET", "/")
	}
	pages, events := 0, 0
	for pages < 40 {
		d := rec.next(t).Detail.HTTP
		pages += d.Pages
		events++
	}
	if pages != 40 || events > 6 {
		t.Fatalf("%d pages in %d events", pages, events)
	}
}

func TestWhoHurriesIsHeldBackAndNobodyGetsForEver(t *testing.T) {
	e, _ := mazed(t)
	h := hit{e: e, p: &plan{listener: wire.Listener{ID: "web"}}, peer: "10.0.0.1"}
	now := time.Now()
	var wait time.Duration
	for range mazePages {
		if _, w, ok := h.mazeEnter(now); w != 0 || !ok {
			t.Fatal("held back too early")
		}
	}
	for range 500 {
		_, wait, _ = h.mazeEnter(now)
	}
	if wait != mazeWait {
		t.Fatalf("held back %s", wait)
	}
	if _, w, _ := h.mazeEnter(now.Add(2 * time.Minute)); w != 0 {
		t.Fatal("still held back after a pause")
	}
	var ok bool
	for range mazeMost {
		_, _, ok = h.mazeEnter(now)
	}
	if ok {
		t.Fatal("it has no end for one visitor either")
	}
}

// A thousand readers at a time: the decoys' share of the host stays small.
func TestAThousandReadersTakeLittleMemory(t *testing.T) {
	e, _ := mazed(t)
	p := e.who()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	var all sync.WaitGroup
	for i := range 1000 {
		all.Go(func() {
			h := hit{e: e, p: &plan{listener: wire.Listener{ID: "web"}}, peer: "10.1." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250)}
			at := "/" + p.mazeTop()[i%4]
			for range 5 {
				h.mazeEnter(time.Now())
				_, body := p.mazePage(at+"/", nil)
				for _, to := range linked(at+"/", body)[1:] {
					if strings.HasSuffix(to, "/") {
						at = strings.TrimSuffix(to, "/")
						break
					}
				}
			}
		})
	}
	all.Wait()
	runtime.GC()
	runtime.ReadMemStats(&after)
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > 8<<20 {
		t.Fatalf("%d KB are still held", grew>>10)
	}
}
