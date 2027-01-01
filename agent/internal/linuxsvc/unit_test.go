package linuxsvc

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func options() Options {
	return Options{Name: "deceptionfield-agent", Exe: "/usr/local/lib/deceptionfield-agent/deceptionfield-agent",
		Dir: "/etc/deceptionfield-agent", Writable: []string{"-/srv/share"}, Limited: true}
}

func TestTheUnitLeavesOnlyWhatDecoysNeed(t *testing.T) {
	u := Unit(options())
	for _, want := range []string{
		"SystemCallFilter=@system-service fanotify_init fanotify_mark chroot\n", "NoNewPrivileges=yes\n", "ProtectSystem=strict\n", "ProtectHome=read-only\n", "MemoryDenyWriteExecute=yes\n",
		"ReadWritePaths=/etc/deceptionfield-agent /usr/local/lib/deceptionfield-agent -/srv/share\n",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_NET_ADMIN CAP_SYS_ADMIN CAP_SETUID CAP_SETGID CAP_SYS_CHROOT\n",
		`ExecStart="/usr/local/lib/deceptionfield-agent/deceptionfield-agent" run --dir "/etc/deceptionfield-agent"` + "\n",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("no %q in\n%s", want, u)
		}
	}
	for _, not := range []string{"CAP_DAC_OVERRIDE", "/home", "/root", "CAP_SYS_MODULE", "StandardOutput"} {
		if strings.Contains(u, not) {
			t.Errorf("%s in\n%s", not, u)
		}
	}
	o := options()
	o.Profiles = true
	if u := Unit(o); !strings.Contains(u, "-/home -/root") || !strings.Contains(u, "CAP_DAC_OVERRIDE") || !strings.Contains(u, "ProtectHome=no") {
		t.Errorf("profile bait cannot be written:\n%s", u)
	}
	o.Limited = false
	if u := Unit(o); strings.Contains(u, "NoNewPrivileges") || !strings.Contains(u, "Restart=always") {
		t.Errorf("unlimited:\n%s", u)
	}
}

func TestANameOfItsOwnSaysNothing(t *testing.T) {
	o := Options{Name: "node-metrics", Exe: "/usr/local/lib/node-metrics/node-metrics", Dir: "/etc/node-metrics", Limited: true, Quiet: true}
	u := strings.ToLower(Unit(o))
	for _, word := range []string{"decept", "decoy", "honey"} {
		if strings.Contains(u, word) {
			t.Errorf("%q in\n%s", word, u)
		}
	}
	if !strings.Contains(u, "--log\n") || !strings.Contains(u, "standardoutput=null") {
		t.Errorf("it logs to the journal:\n%s", u)
	}
	for name, ok := range map[string]bool{"node-metrics": true, "a": false, "-x": false, "Bad": false, "x y": false, "../x": false,
		"abc": true, strings.Repeat("a", 33): false} {
		if ValidName.MatchString(name) != ok {
			t.Errorf("%q valid: %v", name, !ok)
		}
	}
}

func TestAnExistingUnitKeepsItsDirectory(t *testing.T) {
	for _, dir := range []string{"/etc/deceptionfield-agent", `/opt/a "b" 100%/c$d`} {
		o := options()
		o.Dir = dir
		if got, ours := DirOf(Unit(o)); got != dir || !ours {
			t.Errorf("%q read back as %q, %v", dir, got, ours)
		}
	}
	// What install scripts wrote before 0.2.4, with and without a directory.
	old := "[Unit]\nDescription=Deception Field agent\n[Service]\nExecStart=\"/usr/local/bin/deceptionfield-agent\" \"run\""
	if got, ours := DirOf(old + "\nRestart=always\n"); got != "" || !ours {
		t.Errorf("%q %v", got, ours)
	}
	if got, ours := DirOf(old + " \"--dir\" \"/var/df\"\n"); got != "/var/df" || !ours {
		t.Errorf("%q %v", got, ours)
	}
	if _, ours := DirOf("[Unit]\nDescription=OpenSSH\n[Service]\nExecStart=/usr/sbin/sshd -D\n"); ours {
		t.Error("another service taken for this one")
	}
}

func TestLimitsAreReadFromTheKernel(t *testing.T) {
	for status, want := range map[string]bool{
		"NoNewPrivs:\t1\nCapBnd:\t0000000000203400\n": true, "NoNewPrivs:\t0\nCapBnd:\t0000000000203400\n": false,
		"NoNewPrivs:\t1\nCapBnd:\t000001ffffffffff\n": false, "": false,
	} {
		if limitsIn(status) != want {
			t.Errorf("%q: %v", status, !want)
		}
	}
}

func TestABinaryAmongOthersGetsAFolderOfItsOwn(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "agent-x")
	for _, name := range []string{"agent-x", "agent-x.previous"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o755); err != nil { // #nosec G306
			t.Fatal(err)
		}
	}
	if !alone(exe) {
		t.Fatal("an update's leftovers are its own")
	}
	os.WriteFile(filepath.Join(dir, "other"), nil, 0o600)
	if alone(exe) {
		t.Fatal("another program is in the folder")
	}
	// The folder of a fresh host's /usr/local/bin is empty but for the agent, and
	// still everyone's.
	for _, exe := range []string{"/usr/local/bin/agent-x", "/usr/bin/agent-x", "/opt/agent-x"} {
		if alone(exe) {
			t.Fatalf("%s counts as the agent's own folder", exe)
		}
	}
}
