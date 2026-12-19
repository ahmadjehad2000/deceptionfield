//go:build !windows

package filedecoy

import (
	"os"
	"syscall"
	"testing"
	"time"
)

func TestFIFOAtDecoyPathDoesNotStall(t *testing.T) {
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "documents"))
	path := r.m.Paths()["p1"]
	os.Remove(path)
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	// The probe itself must not block on a FIFO swapped in after the lstat.
	if _, err := openProbe(path); err != errNotRegular {
		t.Fatalf("probe of a FIFO: %v", err)
	}
	done := make(chan struct{})
	go func() { r.m.Check(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Check blocked on a FIFO")
	}
	r.wantOneDrift(t, "modify")
	r.wantPresent(t, path)
}
