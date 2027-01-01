package agent

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/deceptionfield/deceptionfield/agent/internal/state"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// A manager in an intruder's hands asks for everything. The machine gives it
// what its owner allows, also from the plan it kept when that manager is gone.
func TestAHostileManagerGetsOnlyWhatTheOwnerAllows(t *testing.T) {
	allowed, forbidden, page := freePort(t), freePort(t), freePort(t)
	m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{"a": "<form>Staff sign-in</form>"},
		Listeners: []wire.Listener{{ID: "good", Protocol: "tcp", Port: &allowed, Banner: "220 ready"},
			{ID: "other", Protocol: "tcp", Port: &forbidden, Banner: "220 ready"}, {ID: "login", Protocol: "http", Port: &page}},
		Placements: []wire.Placement{{ID: "p", Listener: "login", Asset: "a", Path: "/login"}}}
	f := newManager(t, m)
	f.takes = true
	dir := enrolled(t, f.srv.URL)
	path := filepath.Join(dir, "agent.json")
	raw, _ := os.ReadFile(path)
	own := `,"limits":{"ports":["` + strconv.Itoa(allowed) + `","` + strconv.Itoa(page) + `"],"packet_capture":false,"passwords":false,"web_content":false}}`
	if err := os.WriteFile(path, []byte(strings.TrimSuffix(strings.TrimSpace(string(raw)), "}")+own), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(what string) {
		t.Helper()
		if !listening(allowed) || listening(forbidden) || listening(page) {
			t.Fatalf("%s: allowed %v, forbidden port %v, the manager's page %v", what, listening(allowed), listening(forbidden), listening(page))
		}
	}
	r := start(t, dir, fast())
	var last map[string]any
	eventually(t, "a report with limits", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.reports) == 0 {
			return false
		}
		last = f.reports[len(f.reports)-1]
		return last["limits"] != nil
	})
	check("live")
	said := last["limits"].(map[string]any)
	if said["passwords"] != false || said["packet_capture"] != false || said["web_content"] != false || len(said["ports"].([]any)) != 2 {
		t.Errorf("reported %v", said)
	}
	for _, id := range []string{"other", "login"} {
		st := last["listeners"].(map[string]any)[id].(map[string]any)
		if st["ready"] != false || !strings.Contains(st["reason"].(string), "owner does not allow") {
			t.Errorf("%s: %v", id, st)
		}
	}
	r.stop()
	f.srv.Close()
	r = start(t, dir, fast())
	eventually(t, "the kept plan", func() bool { return listening(allowed) })
	check("from the kept plan")
	r.stop()
}

func TestForcedEnrolKeepsWhatTheOwnerChose(t *testing.T) {
	f := newManager(t, nil)
	dir := t.TempDir()
	e := Enrolment{Dir: dir, Manager: f.srv.URL, Bind: "0.0.0.0", Token: "good-token", Hostname: "host-1"}
	cl := wire.NewClient(f.srv.URL, nil)
	if err := Enroll(context.Background(), cl, e, io.Discard); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "agent.json")
	write := func(rest string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(`{"manager":"https://old","bind":"127.0.0.1",`+rest+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`"reach":false,"apart":false,"ca_file":"old.pem","limits":{"ports":["22"],"passwords":false}`)
	e.Force = true
	if err := Enroll(context.Background(), cl, e, io.Discard); err != nil {
		t.Fatal(err)
	}
	got, err := state.Load(dir)
	if err != nil || got.Manager != f.srv.URL || got.Bind != "0.0.0.0" || got.CAFile != "" {
		t.Fatalf("%+v %v", got, err)
	}
	if got.Reach == nil || *got.Reach || got.Apart == nil || *got.Apart || got.Limits == nil || got.Limits.Passwords == nil || got.Limits.Ports == nil {
		t.Errorf("the owner's choices are lost: %+v", got)
	}
	// One that cannot be read is not thrown away, and no token is spent on it.
	write(`"limits":{"port":["22"]}`)
	if err := Enroll(context.Background(), cl, e, io.Discard); err == nil || !strings.Contains(err.Error(), "limits") {
		t.Errorf("enrolled over unreadable limits: %v", err)
	}
	if _, err := state.Load(dir); err == nil {
		t.Error("an agent runs with limits nobody understands")
	}
}
