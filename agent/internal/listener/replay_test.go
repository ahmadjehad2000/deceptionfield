package listener

import (
	"strings"
	"testing"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

func TestTelnetShellRecordsACastOnlyWhenTheManagerTakesIt(t *testing.T) {
	for _, replay := range []bool{true, false} {
		m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{},
			Listeners: []wire.Listener{{ID: "decoy", Protocol: "telnet", Port: intPtr(0)}}}
		e, rec := start(t, m, 1, func(e *Engine) { e.SetDetail(true); e.SetCapture(2, "research"); e.SetReplay(replay) })
		exchange(t, e.addr("decoy"), "root\r\ntoor\r\nuname -a\r\nAUTH hunter2\r\nexit\r\n")
		s := rec.next(t).Detail.Session
		if !replay {
			if s.Cast != nil || len(s.Commands) != 3 {
				t.Fatalf("cast without replay: %+v", s)
			}
			continue
		}
		var typed []string
		var shown strings.Builder
		last := -1
		for _, f := range s.Cast {
			if f.T < last || (f.K != "i" && f.K != "o") {
				t.Fatalf("frame %+v after %d", f, last)
			}
			last = f.T
			if f.K == "i" {
				typed = append(typed, f.D)
			} else {
				shown.WriteString(f.D)
			}
		}
		if strings.Join(typed, "|") != "uname -a|AUTH [redacted]|exit" { // A password never reaches the cast.
			t.Fatalf("typed %q", typed)
		}
		if out := shown.String(); !strings.Contains(out, "Linux ") || !strings.Contains(out, "logout") ||
			strings.Contains(out, "toor") {
			t.Fatalf("shown %q", out)
		}
	}
}

func TestCastFramesStayInBounds(t *testing.T) {
	s := &session{}
	s.frame("o", "a\x1b[31mred\x00\x07\r\n\t\u0085é")
	if s.cast[0].D != "a[31mred\r\n\té" {
		t.Fatalf("cleaned %q", s.cast[0].D)
	}
	for i := 0; i < 300; i++ {
		s.frame("o", strings.Repeat("x", 900))
	}
	total := 0
	for _, f := range s.cast {
		if len(f.D) > castText {
			t.Fatalf("frame of %d", len(f.D))
		}
		total += len(f.D)
	}
	if len(s.cast) > castFrames || total > castTotal {
		t.Fatalf("%d frames, %d characters", len(s.cast), total)
	}
	s.frame("o", "")
	var none *session
	none.frame("o", "x") // A decoy without a session records nothing, and does not fail.
}
