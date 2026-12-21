//go:build !windows

// eslogger is macOS's; these tests feed it POSIX paths, which Windows would rewrite.

package filedecoy

import (
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

type fakeES struct {
	w      *io.PipeWriter
	stderr string
	done   chan struct{}
}

func esRig(t *testing.T, startErr error) (*esWatcher, *fakeES, chan wire.Actor, *sync.Mutex, *[]string) {
	var mu sync.Mutex
	var paths []string
	actors := make(chan wire.Actor, 8)
	f := &fakeES{done: make(chan struct{})}
	w := newESWatcher(func(p string, a wire.Actor) {
		mu.Lock()
		paths = append(paths, p)
		mu.Unlock()
		actors <- a
	}, func() (*esProcess, error) {
		if startErr != nil {
			return nil, startErr
		}
		r, pw := io.Pipe()
		f.w = pw
		return &esProcess{lines: r, stop: func() { pw.Close() }, wait: func() (string, error) {
			return f.stderr, errors.New("exit status 1")
		}}, nil
	})
	t.Cleanup(w.Close)
	return w, f, actors, &mu, &paths
}

func esLine(pid int, exe, path string) string {
	return `{"schema_version":1,"event_type":10,"process":{"audit_token":{"pid":` + itoa(pid) + `,"euid":501},` +
		`"executable":{"path":"` + strings.ReplaceAll(exe, "/", `\/`) + `"}},"event":{"open":{"fflag":1,` +
		`"file":{"path":"` + strings.ReplaceAll(path, "/", `\/`) + `","path_truncated":false}}}}` + "\n"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func waitWatch(t *testing.T, w *esWatcher, paths map[string]string, state string) wire.WatchState {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		st := w.Watch(paths)
		if st.State == state {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("never %s: %+v", state, st)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestEsloggerReportsOpensOfDecoys(t *testing.T) {
	w, f, actors, mu, paths := esRig(t, nil)
	decoys := map[string]string{"p1": "/Users/ana/Documents/passwords.xlsx"}
	if st := w.Watch(decoys); st.State != "starting" {
		t.Fatalf("%+v", st)
	}
	go func() {
		io.WriteString(f.w, esLine(77, "/usr/bin/mdworker", "/System/Library/x.plist"))
		io.WriteString(f.w, esLine(os.Getpid(), "/opt/df/agent", "/Users/ana/Documents/passwords.xlsx"))
		io.WriteString(f.w, esLine(412, "/usr/bin/cat", "/Users/ana/Documents/passwords.xlsx"))
		io.WriteString(f.w, esLine(413, "/usr/bin/cat", "/Users/ana/Documents/passwords.xlsx.bak"))
		io.WriteString(f.w, "not json "+`"/Users/ana/Documents/passwords.xlsx"`+"\n")
	}()
	waitWatch(t, w, decoys, "watching")
	select {
	case a := <-actors:
		if a.Pid != 412 || a.Process != "cat" || a.User != "501" {
			t.Fatalf("%+v", a)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no open reported")
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(*paths) != 1 || (*paths)[0] != "/Users/ana/Documents/passwords.xlsx" {
		t.Fatalf("%v", *paths)
	}
}

func TestEsloggerWithoutAccessIsUnavailable(t *testing.T) {
	w, f, _, _, _ := esRig(t, nil)
	f.stderr = "Failed to create new Endpoint Security client: ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED"
	decoys := map[string]string{"p1": "/Users/ana/x.txt"}
	w.Watch(decoys)
	f.w.Close()
	st := waitWatch(t, w, decoys, "unavailable")
	if st.Reason != reasonESAccess || len(st.Reason) > 120 {
		t.Fatalf("%+v", st)
	}
	// The same set is not tried again; a new one is.
	if w.Watch(decoys).State != "unavailable" {
		t.Fatal("retried an unchanged set")
	}
	if w.Watch(map[string]string{"p2": "/Users/ana/y.txt"}).State != "starting" {
		t.Fatal("a new set was not tried")
	}
}

func TestEsloggerReasons(t *testing.T) {
	for _, c := range []struct {
		err    error
		stderr string
		want   string
	}{
		{os.ErrNotExist, "", reasonNoEslogger},
		{nil, "ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED", reasonESRoot},
		{nil, "", reasonESStopped},
		{nil, "something odd\nmore", reasonESStopped + ": something odd"},
		{nil, strings.Repeat("x", 300), reasonESStopped + ": " + strings.Repeat("x", 80)},
	} {
		if got := esReason(c.err, c.stderr); got != c.want {
			t.Errorf("%v %q: %q", c.err, c.stderr, got)
		}
	}
	w, _, _, _, _ := esRig(t, os.ErrNotExist)
	if st := w.Watch(map[string]string{"p": "/x"}); st.State != "unavailable" || st.Reason != reasonNoEslogger {
		t.Fatalf("%+v", st)
	}
}
