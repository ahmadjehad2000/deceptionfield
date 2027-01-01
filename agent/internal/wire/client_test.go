package wire

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

func info() AgentInfo {
	return AgentInfo{Version: "0.1.0", OS: "linux", Arch: "amd64", Mode: "network", Capabilities: []string{"http"}}
}

func decode(t *testing.T, r *http.Request) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestEnrollSendsBodyAndParsesCredential(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/wire/enroll/" || r.Method != "POST" || r.Header.Get("Authorization") != "" {
			t.Errorf("bad request %s %s auth=%q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
		}
		m := decode(t, r)
		if m["token"] != "tok" || m["hostname"] != "host1" || m["agent"].(map[string]any)["os"] != "linux" || len(m) != 3 {
			t.Errorf("body %v", m)
		}
		w.WriteHeader(201)
		w.Write([]byte(`{"credential":"cred","sensor":"s1","site":"hq"}`))
	}))
	defer srv.Close()
	got, err := NewClient(srv.URL, nil).Enroll(context.Background(), "tok", "host1", info())
	if err != nil || got != (EnrollResult{"cred", "s1", "hq"}) {
		t.Fatalf("%v %v", got, err)
	}
}

func TestEnrollClientWaitsLongerThanSync(t *testing.T) {
	if got := NewEnrollClient("http://m", nil, false).hc.Timeout; got != 30*time.Second {
		t.Errorf("enrol timeout %v, want 30s", got)
	}
	if got := NewClient("http://m", nil).hc.Timeout; got != 4*time.Second {
		t.Errorf("sync timeout %v, want 4s", got)
	}
}

func TestSyncSendsBearerAndContractOne(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/wire/sync/" || r.Header.Get("Authorization") != "Bearer cred" {
			t.Errorf("bad request %s %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		m := decode(t, r)
		if m["contract"] != float64(1) {
			t.Errorf("contract %v", m["contract"])
		}
		if m["agent"].(map[string]any)["os"] != "linux" {
			t.Errorf("agent %v", m["agent"])
		}
		if _, ok := m["runtime"]; ok {
			t.Error("runtime must not be sent")
		}
		for _, k := range []string{"backlog", "stored", "ack", "loss", "gaps", "listeners", "reached"} {
			if _, ok := m[k]; !ok {
				t.Errorf("missing %s", k)
			}
		}
		w.Write([]byte(`{"runtime_supported":true,"runtime":null,"manifest":{"schema_version":1,"site":"hq","sensor":"s1","assets":{"a":"x"},` +
			`"listeners":[{"id":"l1","protocol":"http","port":8080,"banner":""}],"placements":[],"exceptions":[]},` +
			`"commissioning":true,"revision":7,"generation":3,"reset_epoch":2}`))
	}))
	defer srv.Close()
	a := info()
	r := Report{Agent: &a, Contract: 1, Gaps: []Loss{}, Listeners: map[string]State{"l1": {Ready: true}}, Reached: map[string]time.Time{}}
	d, err := NewClient(srv.URL, nil).Sync(context.Background(), "cred", r)
	if err != nil {
		t.Fatal(err)
	}
	if d.Manifest == nil || d.Manifest.Listeners[0].Port == nil || *d.Manifest.Listeners[0].Port != 8080 || *d.Revision != 7 || d.Generation != 3 || d.ResetEpoch != 2 {
		t.Fatalf("%+v", d)
	}
}

func TestSendReturnsAcceptedIDs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := decode(t, r)
		if r.URL.Path != "/wire/events/" || r.Header.Get("Authorization") != "Bearer cred" || len(m["events"].([]any)) != 1 {
			t.Errorf("bad request %s %v", r.URL.Path, m)
		}
		w.Write([]byte(`{"accepted":["e1"]}`))
	}))
	defer srv.Close()
	got, err := NewClient(srv.URL, nil).Send(context.Background(), "cred", []Event{{Version: 1, ID: "e1", Observed: time.Now()}})
	if err != nil || !reflect.DeepEqual(got, []string{"e1"}) {
		t.Fatalf("%v %v", got, err)
	}
}

func status(code int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
		w.Write([]byte(`{"error":"x"}`))
	}))
}

func TestErrorClassification(t *testing.T) {
	c := context.Background()
	for _, tc := range []struct {
		code     int
		rejected bool
		contract bool
	}{{403, true, false}, {422, false, true}, {500, false, false}, {404, false, false}, {401, false, false}} {
		srv := status(tc.code)
		cl := NewClient(srv.URL, nil)
		_, e1 := cl.Sync(c, "secret-cred", Report{})
		_, e2 := cl.Send(c, "secret-cred", nil)
		_, e3 := cl.Enroll(c, "secret-tok", "h", info())
		srv.Close()
		for _, err := range []error{e1, e2, e3} {
			if err == nil {
				t.Fatalf("%d: want error", tc.code)
			}
			if errors.Is(err, ErrRejected) != tc.rejected || errors.Is(err, ErrContract) != tc.contract {
				t.Errorf("%d: wrong class %v", tc.code, err)
			}
			if strings.Contains(err.Error(), "secret") {
				t.Errorf("secret leaked: %v", err)
			}
		}
	}
}

func Test403IsErrRejected(t *testing.T) {
	srv := status(403)
	defer srv.Close()
	_, err := NewClient(srv.URL, nil).Sync(context.Background(), "c", Report{})
	if !errors.Is(err, ErrRejected) {
		t.Fatal(err)
	}
}

func Test500IsTransientNotRejected(t *testing.T) {
	srv := status(500)
	defer srv.Close()
	_, err := NewClient(srv.URL, nil).Sync(context.Background(), "c", Report{})
	if err == nil || errors.Is(err, ErrRejected) || errors.Is(err, ErrContract) {
		t.Fatal(err)
	}
}

func TestTransportErrorOmitsCredential(t *testing.T) {
	srv := status(200)
	url := srv.URL
	srv.Close()
	_, err := NewClient(url, nil).Sync(context.Background(), "secret-cred", Report{})
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatal(err)
	}
}

func TestEventJSONShape(t *testing.T) {
	loc := time.FixedZone("x", 3600)
	b, err := json.Marshal(Event{Version: 1, ID: "e", Revision: 1, Observed: time.Date(2026, 1, 2, 3, 4, 5, 0, loc),
		Listener: "l", Peer: "10.0.0.1", Action: "GET", Outcome: "served"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(b, &m)
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	want := strings.Split("action,id,listener,observed,outcome,peer,placement,revision,version", ",")
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("keys %v", keys)
	}
	if m["placement"] != nil {
		t.Errorf("placement %v", m["placement"])
	}
	if m["observed"] != "2026-01-02T03:04:05+01:00" {
		t.Errorf("observed %v", m["observed"])
	}
}

func TestManifestOptionalKeysOmitted(t *testing.T) {
	b, _ := json.Marshal(Placement{ID: "p"})
	if strings.Contains(string(b), "valid_from") || strings.Contains(string(b), "expires") || strings.Contains(string(b), "token_digest") {
		t.Fatalf("%s", b)
	}
}

func TestZeroValuesMarshalEmptyNotNull(t *testing.T) {
	b, err := json.Marshal(Report{Agent: &AgentInfo{}})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(b, &m)
	for _, k := range []string{"gaps", "listeners", "reached"} {
		if m[k] == nil {
			t.Errorf("%s is null", k)
		}
	}
	if m["agent"].(map[string]any)["capabilities"] == nil {
		t.Error("capabilities is null")
	}
	b, _ = json.Marshal(AgentInfo{})
	if strings.Contains(string(b), "null") {
		t.Errorf("%s", b)
	}
}

func TestFileShapes(t *testing.T) {
	var l Listener
	if err := json.Unmarshal([]byte(`{"id":"endpoint","protocol":"file","port":null}`), &l); err != nil || l.Port != nil {
		t.Fatalf("%+v %v", l, err)
	}
	b, _ := json.Marshal(Event{Actor: &Actor{Process: "cat", Pid: 12}})
	if !strings.Contains(string(b), `"actor":{"process":"cat","pid":12}`) {
		t.Fatalf("%s", b)
	}
	b, _ = json.Marshal(Report{})
	if strings.Contains(string(b), "files") || strings.Contains(string(b), "watch") {
		t.Fatalf("empty file blocks sent: %s", b)
	}
	b, _ = json.Marshal(Report{Files: map[string]FileState{"p1": {State: "failed", Reason: "x"}}, Watch: &WatchState{State: "off"}})
	if !strings.Contains(string(b), `"files":{"p1":{"state":"failed","reason":"x"}},"watch":{"state":"off","reason":""}`) {
		t.Fatalf("%s", b)
	}
	b, _ = json.Marshal(Placement{ID: "p", FileName: "a.txt", FileLocation: "shared"})
	if strings.Contains(string(b), `"path"`) || !strings.Contains(string(b), `"file_name":"a.txt","file_location":"shared"`) {
		t.Fatalf("%s", b)
	}
}

// WIRE-042: a 422 carries the manager's reason, cut and printable, and is
// still ErrContract; an answer without one is the bare error.
func TestContractErrorCarriesTheManagersReason(t *testing.T) {
	for body, want := range map[string]string{
		`{"error":"events.0.peer: Input is not a valid IPv4 address"}`: ErrContract.Error() + ": events.0.peer: Input is not a valid IPv4 address",
		`{"error":"a\nb"}`: ErrContract.Error() + ": a b",
		`not json`:         ErrContract.Error(),
		`{"error":""}`:     ErrContract.Error(),
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(422)
			w.Write([]byte(body))
		}))
		_, err := NewClient(srv.URL, nil).Send(context.Background(), "c", nil)
		srv.Close()
		if !errors.Is(err, ErrContract) || err.Error() != want {
			t.Errorf("%s: got %v", body, err)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(422)
		w.Write([]byte(`{"error":"` + strings.Repeat("x", 500) + `"}`))
	}))
	defer srv.Close()
	_, err := NewClient(srv.URL, nil).Send(context.Background(), "c", nil)
	if len(err.Error()) != len(ErrContract.Error())+2+200 {
		t.Errorf("not cut to 200: %d", len(err.Error()))
	}
}
