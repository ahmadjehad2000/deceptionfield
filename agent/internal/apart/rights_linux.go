package apart

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

const (
	capSetgid, capSetuid, capChroot = 6, 7, 18

	setNoNewPrivs = 38 // PR_SET_NO_NEW_PRIVS
)

// errService is a service of an earlier release, which lacks the rights to
// give rights up with.
var errService = errors.New("its service is from an earlier release: run the agent's `service install` once more on this host")

func capabilities() (set uint64) {
	raw, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		return 0
	}
	for l := range strings.Lines(string(raw)) {
		if value, ok := strings.CutPrefix(l, "CapEff:"); ok {
			fmt.Sscanf(strings.TrimSpace(value), "%x", &set)
		}
	}
	return set
}

// able says why the decoys cannot be kept apart here.
func able() error {
	if os.Geteuid() != 0 {
		return errors.New("it does not run as root, so its decoys have no more rights to lose")
	}
	const need = 1<<capSetgid | 1<<capSetuid | 1<<capChroot
	if capabilities()&need != need {
		return errService
	}
	return nil
}

// setIDs changes the user of every thread; leaving root takes the
// capabilities along.
func setIDs(id int) error {
	if err := syscall.Setresgid(id, id, id); err != nil {
		return err
	}
	// Nothing it starts can have more rights than it has. Not in a build with
	// cgo (tests), where a call cannot be made on every thread.
	if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, setNoNewPrivs, 1, 0); errno != 0 && errno != syscall.ENOTSUP {
		return errno
	}
	return syscall.Setresuid(id, id, id)
}
