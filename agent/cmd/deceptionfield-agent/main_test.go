package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/deceptionfield/deceptionfield/agent/internal/winsvc"
)

func TestEnrollValidatesBind(t *testing.T) {
	t.Setenv("DF_ENROLL_TOKEN", "")
	dir := filepath.Join(t.TempDir(), "agent")
	args := func(bind string) []string {
		return []string{"--manager", "http://127.0.0.1:1", "--dir", dir, "--bind", bind}
	}
	for _, bind := range []string{"localhost", "", "0.0.0.0:18721", "10.0.0.256", "eth0"} {
		err := enroll(args(bind))
		if err == nil || !strings.Contains(err.Error(), "--bind must be an IP address") {
			t.Errorf("bind %q: %v", bind, err)
		}
	}
	// A valid address passes validation and fails on the next check: no token.
	for _, bind := range []string{"0.0.0.0", "::", "127.0.0.1", "192.0.2.10", "fe80::1"} {
		err := enroll(args(bind))
		if err == nil || !strings.Contains(err.Error(), "--token or DF_ENROLL_TOKEN is required") {
			t.Errorf("bind %q: %v", bind, err)
		}
	}
}

func TestServiceUsage(t *testing.T) {
	if !strings.Contains(usage, "deceptionfield-agent service install [--dir DIR] [--profiles] [--unconfined] | uninstall | start | stop") {
		t.Errorf("usage lacks the service commands:\n%s", usage)
	}
	if strings.Contains(usage, "service run") {
		t.Errorf("usage shows the hidden service run:\n%s", usage)
	}
	for _, args := range [][]string{
		nil,
		{"bogus"},
		{"start", "extra"},
		{"stop", "--dir", "x"},
		{"uninstall", "extra"},
		{"install", "extra"},
		{"run", "extra"},
	} {
		if err := service(args); !errors.Is(err, errUsage) {
			t.Errorf("service %q: %v; want the usage error", args, err)
		}
	}
	for _, args := range [][]string{{"install", "--bogus"}, {"run", "--bogus"}} {
		if err := service(args); err == nil {
			t.Errorf("service %q: no error", args)
		}
	}
	// Outside the SCM, service run points at run, and leaves no agent.log.
	runDir := t.TempDir()
	err := service([]string{"run", "--dir", runDir})
	if _, serr := os.Stat(filepath.Join(runDir, "agent.log")); !os.IsNotExist(serr) {
		t.Errorf("service run outside the SCM created agent.log: %v", serr)
	}
	if runtime.GOOS == "windows" {
		if !errors.Is(err, winsvc.ErrNotService) || !strings.Contains(err.Error(), "use run") {
			t.Errorf("service run outside the SCM: %v", err)
		}
	} else if !errors.Is(err, winsvc.ErrUnsupported) {
		t.Errorf("service run off Windows: %v", err)
	}
}

func TestServiceLogRotates(t *testing.T) {
	dir := t.TempDir()
	w, err := openServiceLog(dir)
	if err != nil {
		t.Fatal(err)
	}
	line := []byte(strings.Repeat("x", 1<<20-1) + "\n")
	for range 11 {
		if _, err := w.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	size := func(name string) int64 {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return st.Size()
	}
	if got := size("agent.log.1"); got != 10<<20 {
		t.Errorf("agent.log.1 is %d bytes; want the first 10 MiB", got)
	}
	if got := size("agent.log"); got != 1<<20 {
		t.Errorf("agent.log is %d bytes; want the last 1 MiB", got)
	}
	// Reopening appends.
	w, err = openServiceLog(dir)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("stopping\n"))
	w.Close()
	if got := size("agent.log"); got != 1<<20+9 {
		t.Errorf("reopened agent.log is %d bytes", got)
	}
	// A second rotation replaces agent.log.1: the ninth write would take
	// agent.log (1 MiB + 9 bytes + 8 MiB) past 10 MiB.
	w, _ = openServiceLog(dir)
	for range 10 {
		w.Write(line)
	}
	w.Close()
	if got := size("agent.log.1"); got != 9<<20+9 {
		t.Errorf("agent.log.1 after a second rotation is %d bytes", got)
	}
}

func TestServiceLogTruncatesWhenRotationFails(t *testing.T) {
	dir := t.TempDir()
	// A folder named agent.log.1 makes the rename fail.
	if err := os.Mkdir(filepath.Join(dir, "agent.log.1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "agent.log.1", "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := openServiceLog(dir)
	if err != nil {
		t.Fatal(err)
	}
	line := []byte(strings.Repeat("x", 1<<20-1) + "\n")
	for range 25 {
		if _, err := w.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	st, err := os.Stat(filepath.Join(dir, "agent.log"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() > 10<<20 {
		t.Errorf("agent.log grew to %d bytes with rotation failing", st.Size())
	}
	if st.Size() != 5<<20 {
		t.Errorf("agent.log is %d bytes; want the 5 MiB written since the last truncation", st.Size())
	}
}
