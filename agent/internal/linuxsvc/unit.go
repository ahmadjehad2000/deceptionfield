// Package linuxsvc writes and manages the agent's systemd service, with no
// more of the host than its decoys need: the agent is the program on the host
// that is meant to be attacked.
package linuxsvc

import (
	"fmt"
	"os"
	slash "path"
	"path/filepath"
	"regexp"
	"strings"
)

// Options are what the unit depends on.
type Options struct {
	Name     string   // the program, unit and log name
	Exe      string   // the binary, in a folder of its own (Install sees to it)
	Dir      string   // the state directory
	Writable []string // folders decoy files go in, besides Dir and the binary's
	Profiles bool     // it may edit users' profiles: bait in shell histories and SSH configs
	Limited  bool     // off: as before 0.2.4, root without limits
	Quiet    bool     // log to agent.log in Dir, not to the journal, under a neutral name
}

// ValidName is what a program may be called: it names files, a folder and a
// unit.
var ValidName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}[a-z0-9]$`)

// capabilities the decoys use, and what for. Everything else is dropped for
// good, so a hole in a decoy is not a hole in the host.
var capabilities = []string{
	"CAP_NET_BIND_SERVICE", // decoys on ports below 1024
	"CAP_NET_RAW",          // packet capture; decoy hosts' ARP and NDP
	"CAP_NET_ADMIN",        // decoy hosts' addresses
	"CAP_SYS_ADMIN",        // fanotify: who opened a decoy file
	"CAP_SETUID",           // to take every right from the decoys' own process
	"CAP_SETGID",           // (internal/apart): its user,
	"CAP_SYS_CHROOT",       // and the disk
}

// profileCapabilities let it write files of other users, and give them back.
var profileCapabilities = []string{"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER"}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(s) + `"`
}

func path(s string) string {
	return strings.NewReplacer(`%`, `%%`, ` `, `\x20`).Replace(s)
}

// Unit is the unit file.
func Unit(o Options) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	described := "Deception Field agent"
	if o.Quiet {
		described = o.Name
	}
	line("[Unit]")
	line("Description=%s", described)
	line("Wants=network-online.target")
	line("After=network-online.target")
	line("")
	line("[Service]")
	// "-": there is no previous binary before the first update, and one from
	// before 0.2.4 does not know the command.
	line("ExecStartPre=-%s guard --dir %s", quote(o.Exe+".previous"), quote(o.Dir))
	quiet := ""
	if o.Quiet {
		quiet = " --log"
	}
	line("ExecStart=%s run --dir %s%s", quote(o.Exe), quote(o.Dir), quiet)
	line("Restart=always")
	line("RestartSec=5")
	// An agent that stands still without ending would hold up whoever opens a
	// decoy file. Killed at once: one that is stopped takes no other signal.
	line("WatchdogSec=30")
	line("WatchdogSignal=SIGKILL")
	line("NotifyAccess=main")
	if o.Quiet {
		line("StandardOutput=null")
		line("StandardError=null")
	}
	if o.Limited {
		caps := capabilities
		if o.Profiles {
			caps = append(append([]string{}, caps...), profileCapabilities...)
		}
		// A unit has Linux paths, whatever system writes or tests it.
		writable := append([]string{o.Dir, slash.Dir(o.Exe)}, o.Writable...)
		home := "ProtectHome=read-only"
		if o.Profiles {
			writable, home = append(writable, "-/home", "-/root"), "ProtectHome=no"
		}
		for i, w := range writable {
			writable[i] = path(w)
		}
		line("")
		line("# What it may do on this host, and nothing else.")
		line("NoNewPrivileges=yes")
		line("CapabilityBoundingSet=%s", strings.Join(caps, " "))
		line("AmbientCapabilities=")
		line("ProtectSystem=strict")
		line("ReadWritePaths=%s", strings.Join(writable, " "))
		line(home)
		line("PrivateTmp=yes")
		line("PrivateDevices=yes")
		line("DevicePolicy=closed")
		line("ProtectKernelTunables=yes")
		line("ProtectKernelModules=yes")
		line("ProtectKernelLogs=yes")
		line("ProtectControlGroups=yes")
		line("ProtectClock=yes")
		line("ProtectHostname=yes")
		line("RestrictNamespaces=yes")
		line("RestrictRealtime=yes")
		line("RestrictSUIDSGID=yes")
		line("LockPersonality=yes")
		line("MemoryDenyWriteExecute=yes")
		line("RemoveIPC=yes")
		line("KeyringMode=private")
		line("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK AF_PACKET")
		line("SystemCallArchitectures=native")
		// chroot is for the decoys' own process (internal/apart), which locks
		// itself in an empty folder; no group of calls for services has it.
		line("SystemCallFilter=@system-service fanotify_init fanotify_mark chroot")
		line("SystemCallErrorNumber=EPERM")
		line("LimitNOFILE=65536")
		line("TasksMax=512")
		line("MemoryMax=1G")
		line("OOMScoreAdjust=500")
	}
	line("")
	line("[Install]")
	line("WantedBy=multi-user.target")
	return b.String()
}

// stateDir finds the --dir of an existing unit of this agent, so a service
// written again keeps the enrolment it had.
var execStart = regexp.MustCompile(`(?m)^ExecStart=(.*)$`)
var dirFlag = regexp.MustCompile(`--dir"?\s+"((?:[^"\\]|\\.)*)"`)

// DirOf is the state directory an existing unit runs with; "" when it names
// none (the default) or is not this agent's.
func DirOf(unit string) (dir string, ours bool) {
	m := execStart.FindStringSubmatch(unit)
	if m == nil || !strings.Contains(m[1], "run") {
		return "", false
	}
	if d := dirFlag.FindStringSubmatch(m[1]); d != nil {
		dir = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `%%`, `%`, `$$`, `$`).Replace(d[1])
	}
	return dir, strings.Contains(unit, "Deception Field agent") || strings.Contains(unit, " guard --dir ")
}

// limitsIn reads /proc/PID/status: NoNewPrivs set, and CAP_SYS_MODULE (16)
// gone from the bounding set, which nothing gives back.
func limitsIn(status string) bool {
	noNew, bounded := false, false
	for _, l := range strings.Split(status, "\n") {
		key, value, _ := strings.Cut(l, ":")
		value = strings.TrimSpace(value)
		switch key {
		case "NoNewPrivs":
			noNew = value == "1"
		case "CapBnd":
			var set uint64
			if _, err := fmt.Sscanf(value, "%x", &set); err == nil {
				bounded = set&(1<<16) == 0
			}
		}
	}
	return noNew && bounded
}

// shared are the folders many programs are installed in. One is never the
// agent's own, even while nothing else is there yet.
var shared = map[string]bool{"/bin": true, "/sbin": true, "/usr/bin": true, "/usr/sbin": true, "/usr/local/bin": true,
	"/usr/local/sbin": true, "/usr/local/lib": true, "/opt": true, "/root": true, "/tmp": true, "/": true}

// alone reports whether a folder is the program's own: not a shared one, and
// holding only it and what an update keeps beside it.
func alone(exe string) bool {
	if shared[slash.Dir(filepath.ToSlash(exe))] {
		return false
	}
	entries, err := os.ReadDir(filepath.Dir(exe))
	if err != nil {
		return false
	}
	base := filepath.Base(exe)
	for _, e := range entries {
		if e.Name() != base && !strings.HasPrefix(e.Name(), base+".") {
			return false
		}
	}
	return true
}
