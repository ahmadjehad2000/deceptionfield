//go:build linux && (amd64 || arm64)

package filedecoy

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Someone who signs in through LDAP, Active Directory or Google OS Login is
// not in /etc/passwd, the only file a build without cgo reads.
func TestSomeoneOfADirectoryIsNamed(t *testing.T) {
	asked := 0
	was := directory
	defer func() { directory = was }()
	directory = &nameService{ask: func(uid string) string {
		asked++
		if uid == "900123456" {
			return "a_person_example_com"
		}
		return ""
	}}
	for range 3 {
		if got := userName("900123456"); got != "a_person_example_com" {
			t.Fatalf("an account of the directory is %q", got)
		}
		if got := userName("900123457"); got != "900123457" {
			t.Fatalf("an account nobody knows is %q", got)
		}
	}
	if asked != 2 {
		t.Fatalf("the directory was asked %d times for two accounts", asked)
	}
	if got := userName("0"); got != "root" || asked != 2 {
		t.Fatalf("root is %q, asked %d", got, asked)
	}
	// A directory that was down is asked again soon.
	now := time.Now()
	s := &nameService{ask: func(string) string { return "" }}
	s.name("7", now)
	s.ask = func(string) string { return "back" }
	if s.name("7", now.Add(nameless/2)) != "" || s.name("7", now.Add(2*nameless)) != "back" {
		t.Fatal("a failed answer was kept wrong")
	}
}

func TestGetentIsAskedAndNotTrustedBlindly(t *testing.T) {
	for line, want := range map[string]string{
		"j.doe:*:900123456:900123456::/home/j.doe:/bin/bash\n": "j.doe",
		"ACME\\j.doe:*:900123456:100::/:/bin/sh":               "ACME\\j.doe",
		"j.doe:*:5:5::/:/bin/sh\n":                             "",
		"j\x1b[2Jdoe:*:900123456:1::/:/bin/sh\n":               "",
		"":                                                     "",
	} {
		if got := passwdName(line, "900123456"); got != want {
			t.Errorf("%q is %q, want %q", line, got, want)
		}
	}
	was := getentPaths
	defer func() { getentPaths = was }()
	fake := filepath.Join(t.TempDir(), "getent")
	write := func(body string) {
		if err := os.WriteFile(fake, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	getentPaths = []string{"/nonexistent/getent", fake}
	write(`[ "$1" = passwd ] && echo "j.doe:*:$2:$2::/:/bin/sh"`)
	if got := getent("900123456"); got != "j.doe" {
		t.Fatalf("getent said %q", got)
	}
	if got := getent("1; reboot"); got != "" {
		t.Fatalf("something that is no number was asked: %q", got)
	}
	write("sleep 30")
	began := time.Now()
	if got := getent("900123456"); got != "" || time.Since(began) > 3*getentWait {
		t.Fatalf("a directory that hangs held it up for %v", time.Since(began))
	}
}
