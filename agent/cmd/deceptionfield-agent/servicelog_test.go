package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

// fakeLog is a log file that records its lines and fails writes on demand.
type fakeLog struct {
	bytes.Buffer
	fail   bool
	closed bool
}

func (f *fakeLog) Write(p []byte) (int, error) {
	if f.fail {
		return 0, errors.New("disk full")
	}
	return f.Buffer.Write(p)
}

func (f *fakeLog) Close() error { f.closed = true; return nil }

// testLazyLog gives a lazyLog with a fake clock, a fallback buffer and opens
// that answer from the queue (nil: open fails).
func testLazyLog(opens ...*fakeLog) (*lazyLog, *time.Time, *bytes.Buffer, *int) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	var fallback bytes.Buffer
	calls := 0
	l := &lazyLog{
		open: func() (io.WriteCloser, error) {
			calls++
			if len(opens) == 0 || opens[0] == nil {
				if len(opens) > 0 {
					opens = opens[1:]
				}
				return nil, errors.New("access denied")
			}
			w := opens[0]
			opens = opens[1:]
			return w, nil
		},
		now:      func() time.Time { return now },
		fallback: &fallback,
	}
	return l, &now, &fallback, &calls
}

func TestLazyLogOpensAtTheFirstWrite(t *testing.T) {
	file := &fakeLog{}
	l, _, fallback, calls := testLazyLog(file)
	if l.state != logUnopened || *calls != 0 {
		t.Fatalf("before any write: state %v, %d opens", l.state, *calls)
	}
	l.Write([]byte("one\n"))
	l.Write([]byte("two\n"))
	if l.state != logOpen || *calls != 1 || file.String() != "one\ntwo\n" || fallback.Len() != 0 {
		t.Fatalf("state %v, %d opens, file %q, fallback %q", l.state, *calls, file.String(), fallback.String())
	}
}

func TestLazyLogRetriesAFailedOpenOnceAMinute(t *testing.T) {
	file := &fakeLog{}
	l, now, fallback, calls := testLazyLog(nil, file)
	l.Write([]byte("a\n"))
	if l.state != logFailed || *calls != 1 || fallback.String() != "a\n" {
		t.Fatalf("failed open: state %v, %d opens, fallback %q", l.state, *calls, fallback.String())
	}
	*now = now.Add(59 * time.Second)
	l.Write([]byte("b\n"))
	if *calls != 1 || fallback.String() != "a\nb\n" {
		t.Fatalf("retried within the minute: %d opens, fallback %q", *calls, fallback.String())
	}
	*now = now.Add(time.Second)
	l.Write([]byte("c\n"))
	if l.state != logOpen || *calls != 2 || file.String() != "c\n" {
		t.Fatalf("after a minute: state %v, %d opens, file %q", l.state, *calls, file.String())
	}
}

func TestLazyLogFailsOverWhenTheFileStopsWriting(t *testing.T) {
	broken := &fakeLog{fail: true}
	again := &fakeLog{}
	l, now, fallback, calls := testLazyLog(broken, again)
	l.Write([]byte("lost\n"))
	if l.state != logFailed || !broken.closed || fallback.String() != "lost\n" {
		t.Fatalf("write error: state %v, closed %v, fallback %q", l.state, broken.closed, fallback.String())
	}
	*now = now.Add(time.Minute)
	l.Write([]byte("back\n"))
	if l.state != logOpen || *calls != 2 || again.String() != "back\n" {
		t.Fatalf("retry: state %v, %d opens, file %q", l.state, *calls, again.String())
	}
}

func TestLazyLogClosedNeverOpens(t *testing.T) {
	file := &fakeLog{}
	l, _, fallback, calls := testLazyLog(file)
	l.Write([]byte("x\n"))
	if err := l.Close(); err != nil || !file.closed || l.state != logClosed {
		t.Fatalf("close: %v, closed %v, state %v", err, file.closed, l.state)
	}
	l.Write([]byte("after\n"))
	if *calls != 1 || fallback.String() != "after\n" {
		t.Fatalf("after close: %d opens, fallback %q", *calls, fallback.String())
	}
	if err := l.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	unopened, _, _, calls := testLazyLog(&fakeLog{})
	if err := unopened.Close(); err != nil || unopened.state != logClosed {
		t.Fatalf("close before any write: %v, state %v", err, unopened.state)
	}
	unopened.Write([]byte("y\n"))
	if *calls != 0 {
		t.Fatalf("a closed log opened its file")
	}
}

func TestRotatingLogClosed(t *testing.T) {
	w, err := openServiceLog(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l := w.(*rotatingLog)
	if l.closed {
		t.Fatal("a new log is closed")
	}
	if err := l.Close(); err != nil || !l.closed {
		t.Fatalf("close: %v, closed %v", err, l.closed)
	}
	if _, err := l.Write([]byte("x\n")); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("write after close: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}
