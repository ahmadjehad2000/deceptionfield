package update

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/winsvc"
)

// S7: the service manager may take longer to start the new program than the
// program gets to sync. Windows waits 5 minutes after a few failures in a day.
func TestTheTimeCountsFromTheFirstStart(t *testing.T) {
	for _, wait := range append(winsvc.Recovery, time.Hour) {
		dir, exe := pending(t)
		begin := t0.Add(wait + time.Second)
		deadline, err := Started(dir, exe, begin)
		if err != nil || !deadline.Equal(begin.Add(RollbackAfter)) {
			t.Fatalf("started %s after the swap: %v %v", wait, deadline, err)
		}
		// The next start does not begin the time again, but gets a moment to sync.
		if next, err := Started(dir, exe, begin.Add(time.Minute)); err != nil || !next.Equal(deadline) {
			t.Fatalf("second start: %v %v", next, err)
		}
		late := begin.Add(RollbackAfter + time.Hour)
		if next, err := Started(dir, exe, late); err != nil || !next.Equal(late.Add(MinRun)) {
			t.Fatalf("third start, after a night switched off: %v %v", next, err)
		}
		if _, err := Started(dir, exe, late.Add(time.Second)); !errors.Is(err, ErrRestart) {
			t.Fatalf("fourth start: %v", err)
		}
	}
}

func TestThePreviousProgramCountsStartsNotTime(t *testing.T) {
	dir, exe := pending(t)
	if back, err := Guard(dir, exe, t0.Add(time.Hour)); back || err != nil {
		t.Fatalf("a machine switched off during the update: %v %v", back, err)
	}
}

// A version that was put back is tried again after a day, or at once when the
// manager passes on that an admin asked, and then once.
func TestAVersionPutBackIsTriedAgain(t *testing.T) {
	dir, exe := pending(t)
	start := t0.Add(6 * time.Hour)
	deadline, err := Started(dir, exe, start)
	if err != nil {
		t.Fatal(err)
	}
	back := deadline.Add(time.Second)
	if err := Overdue(dir, exe, deadline, back); !errors.Is(err, ErrRestart) {
		t.Fatal(err)
	}
	fresh := []byte("new binary")
	srv := serve(t, map[string][]byte{"/a": fresh})
	offer := Offer{Version: "0.2.5", Name: "a", URL: "/a", SHA256: digest(fresh)}
	apply := func(again string, at time.Time) error {
		offer.Again = again
		return Apply(context.Background(), srv.Client(), srv.URL, dir, exe, "0.2.4", offer, at)
	}
	if err := apply("", back.Add(RetryAfter-time.Minute)); err != nil {
		t.Fatalf("within the day: %v", err)
	}
	if err := apply("1", back.Add(time.Minute)); !errors.Is(err, ErrRestart) {
		t.Fatalf("asked by an admin: %v", err)
	}
	fail := func(at time.Time) time.Time {
		deadline, err := Started(dir, exe, at)
		if err != nil {
			t.Fatal(err)
		}
		if err := Overdue(dir, exe, deadline, deadline.Add(time.Second)); !errors.Is(err, ErrRestart) {
			t.Fatal(err)
		}
		return deadline.Add(time.Second)
	}
	back = fail(back.Add(2 * time.Minute))
	if err := apply("1", back.Add(time.Minute)); err != nil {
		t.Fatalf("the same request twice: %v", err)
	}
	if err := apply("1", back.Add(RetryAfter)); !errors.Is(err, ErrRestart) {
		t.Fatalf("after a day: %v", err)
	}
	if r := Report(dir); r != nil {
		t.Fatalf("%+v", r)
	}
	// What an earlier version of the agent recorded has no end: the swap counts.
	if err := save(dir, State{From: "0.2.4", To: "0.2.5", At: t0, Result: "rolled-back"}); err != nil {
		t.Fatal(err)
	}
	if !Refused(dir, "0.2.5", "", t0.Add(time.Hour)) || Refused(dir, "0.2.5", "", t0.Add(RetryAfter)) {
		t.Error("an older record")
	}
}
