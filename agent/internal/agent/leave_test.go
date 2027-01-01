package agent

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// Each request carries the number of the run; the last of a run that is
// stopped says so, and the next run has another number.
func TestAStoppedAgentSaysGoodbye(t *testing.T) {
	var mu sync.Mutex
	var runs, leaving []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		runs, leaving = append(runs, r.Header.Get(wire.RunHeader)), append(leaving, r.Header.Get(wire.LeaveHeader))
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	dir := enrolled(t, srv.URL)
	for range 2 {
		mu.Lock()
		runs, leaving = nil, nil
		mu.Unlock()
		r := start(t, dir, fast())
		eventually(t, "three syncs", func() bool { mu.Lock(); defer mu.Unlock(); return len(runs) >= 3 })
		r.stop()
		mu.Lock()
		last := len(leaving) - 1
		for i := range runs {
			if len(runs[i]) != 32 || runs[i] != runs[0] || (leaving[i] == "1") != (i == last) {
				t.Errorf("request %d of %d: run %q, leaving %q", i, last, runs[i], leaving[i])
			}
		}
		mu.Unlock()
	}
}
