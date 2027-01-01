package limits

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

func read(t *testing.T, text string) *Limits {
	t.Helper()
	var l *Limits
	if err := json.Unmarshal([]byte(text), &l); err != nil {
		t.Fatal(err)
	}
	return l
}

func plan() wire.Desired {
	p := func(n int) *int { return &n }
	return wire.Desired{Capture: "research", Replay: true, Uploads: true, Replies: true, PacketCapture: &wire.PacketCapture{},
		Manifest: &wire.Manifest{
			Listeners: []wire.Listener{{ID: "ssh", Protocol: "ssh", Port: p(22)}, {ID: "login", Protocol: "https", Port: p(443)},
				{ID: "empty", Protocol: "http", Port: p(8080)}, {ID: "db", Protocol: "mysql", Port: p(3306)}, {ID: "files", Protocol: "file"},
				{ID: "lan", Protocol: "decoy-host"}},
			Placements: []wire.Placement{{ID: "page", Listener: "login"}, {ID: "bait", Listener: "files"}},
		}}
}

func ids(d wire.Desired) (out []string) {
	for _, l := range d.Manifest.Listeners {
		out = append(out, l.ID)
	}
	return out
}

func TestWithoutLimitsNothingChanges(t *testing.T) {
	for _, l := range []*Limits{nil, read(t, `{}`), read(t, `{"packet_capture":true,"passwords":true,"web_content":true}`)} {
		d := plan()
		got, refused := l.Cut(d)
		a, _ := json.Marshal(d)
		b, _ := json.Marshal(got)
		if string(a) != string(b) || refused != nil {
			t.Errorf("%s\n%v", b, refused)
		}
		if r := l.Report(); r.Ports != nil || !r.Passwords || !r.PacketCapture || !r.WebContent {
			t.Errorf("%+v", r)
		}
	}
}

func TestTheOwnerHasTheLastWord(t *testing.T) {
	l := read(t, `{"ports":["22", 443, "8000-8999"],"packet_capture":false,"passwords":false,"web_content":false}`)
	d := plan()
	got, refused := l.Cut(d)
	if want := []string{"ssh", "empty", "files", "lan"}; !slices.Equal(ids(got), want) {
		t.Errorf("serves %v", ids(got))
	}
	if !slices.Equal(refused, []string{"login", "db"}) {
		t.Errorf("refused %v", refused)
	}
	if len(got.Manifest.Placements) != 1 || got.Manifest.Placements[0].ID != "bait" {
		t.Errorf("%+v", got.Manifest.Placements)
	}
	if got.Capture != "standard" || got.Replay || got.Uploads || got.Replies || got.PacketCapture != nil {
		t.Errorf("%+v", got)
	}
	if len(d.Manifest.Listeners) != 6 || d.Capture != "research" || d.PacketCapture == nil {
		t.Error("the answer itself was changed")
	}
	if r := l.Report(); !slices.Equal(*r.Ports, []string{"22", "443", "8000-8999"}) || r.Passwords {
		t.Errorf("%+v", r)
	}
	if none, _ := read(t, `{"ports":[]}`).Cut(plan()); !slices.Equal(ids(none), []string{"files", "lan"}) {
		t.Errorf("an empty list allows %v", ids(none))
	}
}

func TestLimitsSurviveBeingWrittenAgain(t *testing.T) {
	l := read(t, `{"ports":["22","8000-8999"],"passwords":false}`)
	raw, _ := json.Marshal(l)
	if string(raw) != `{"ports":["22","8000-8999"],"passwords":false}` {
		t.Errorf("%s", raw)
	}
	if raw, _ = json.Marshal(read(t, `{"ports":[]}`)); string(raw) != `{"ports":[]}` {
		t.Errorf("%s", raw)
	}
}

func TestWhatIsNotUnderstoodIsNeverNoLimit(t *testing.T) {
	for _, text := range []string{`{"package_capture":false}`, `{"ports":"22"}`, `{"ports":["ssh"]}`, `{"ports":["0"]}`, `{"ports":["9-3"]}`,
		`{"ports":["70000"]}`, `{"ports":[1.5]}`, `{"ports":[null]}`, `{"passwords":"no"}`, `[]`, `false`} {
		var c struct {
			Limits *Limits `json:"limits"`
		}
		if err := json.Unmarshal([]byte(`{"limits":`+text+`}`), &c); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: %v", text, err)
		}
	}
}
