package apart

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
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

// whatToDo is for a service that has the right to chroot, but not the call: as
// the agent's own were from 0.2.5-hotfix to 0.2.6-hf.
const whatToDo = ". Run the agent's `service install` once more on this host; in a service file of your own, add chroot to SystemCallFilter"

// end ends the decoys' process. That has become another user, whom the
// service gives the agent no right to signal. So a thread of the agent becomes
// that user, ends its process, and is gone itself.
func end(p *os.Process) {
	if err := p.Kill(); err == nil || !errors.Is(err, os.ErrPermission) {
		return
	}
	user := userOf(p.Pid)
	if user < firstUser || user > lastUser {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // And never unlocked: the thread ends with this function.
		const same = ^uintptr(0)
		if _, _, errno := syscall.RawSyscall(syscall.SYS_SETRESUID, same, uintptr(user), same); errno == 0 {
			p.Kill()
		}
	}()
	<-done
}

// userOf is the user a process runs as; -1 when nobody can say.
func userOf(pid int) int {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return -1
	}
	for l := range strings.Lines(string(raw)) {
		if value, ok := strings.CutPrefix(l, "Uid:"); ok {
			if f := strings.Fields(value); len(f) > 0 {
				if id, err := strconv.Atoi(f[0]); err == nil {
					return id
				}
			}
		}
	}
	return -1
}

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
