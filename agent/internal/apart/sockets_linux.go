package apart

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

// A decoy answers whoever comes to it and never calls anybody. So its process
// gives up, for good, every way to a socket that the agent did not hand it: it
// still accepts, reads and writes. A filter in the kernel (seccomp) refuses the
// rest with EPERM, on each of its threads and on whatever it may start.

const (
	setSeccomp    = 22 // PR_SET_SECCOMP
	seccompFilter = 2  // SECCOMP_MODE_FILTER

	// What a filter is written in (linux/filter.h, linux/seccomp.h).
	loadWord, ifEqual, ifAtLeast, ifAnyBit, answer = 0x20, 0x15, 0x35, 0x45, 0x06

	allow  = 0x7fff0000
	refuse = 0x00050000 | uint32(syscall.EPERM)

	// Sending with this flag on a socket that is not connected connects it. A
	// decoy's own socket, closed for listening, could be such a one; Linux 6
	// refuses that by itself.
	fastOpen = 0x20000000
)

// machine is what the kernel calls a processor and its system calls.
type machine struct {
	arch   uint32
	refuse []uint32
	// The calls that send, by the place of their flags.
	flags3, flags2 []uint32
	// most is the number from which on a call is another machine's (x32), if any.
	most uint32
	// seccomp is the number of the call of that name.
	seccomp uintptr
}

var machines = map[string]machine{
	"amd64": {
		arch: 0xc000003e,
		// socket, connect, bind, listen, socketpair, ptrace,
		// process_vm_readv, process_vm_writev, io_uring_setup, pidfd_getfd
		refuse: []uint32{41, 42, 49, 50, 53, 101, 310, 311, 425, 438},
		flags3: []uint32{44, 307}, // sendto, sendmmsg
		flags2: []uint32{46},      // sendmsg
		most:   0x40000000,

		seccomp: 317,
	},
	"arm64": {
		arch:   0xc00000b7,
		refuse: []uint32{198, 203, 200, 201, 199, 117, 270, 271, 425, 438},
		flags3: []uint32{206, 269},
		flags2: []uint32{211},

		seccomp: 277,
	},
}

type instruction struct {
	code    uint16
	yes, no uint8
	k       uint32
}

// argument is where the lower half of a call's argument is.
func argument(n uint32) uint32 { return 16 + 8*n }

// filter is the program the kernel runs on every system call.
func (m machine) filter() []instruction {
	no := instruction{answer, 0, 0, refuse}
	f := []instruction{
		{loadWord, 0, 0, 4}, // the processor: a call in another's numbers is refused
		{ifEqual, 1, 0, m.arch}, no,
		{loadWord, 0, 0, 0}, // the call's number
	}
	if m.most != 0 {
		f = append(f, instruction{ifAtLeast, 0, 1, m.most}, no)
	}
	for _, call := range m.refuse {
		f = append(f, instruction{ifEqual, 0, 1, call}, no)
	}
	for _, sends := range []struct {
		calls []uint32
		flags uint32
	}{{m.flags3, 3}, {m.flags2, 2}} {
		for _, call := range sends.calls {
			f = append(f, instruction{ifEqual, 0, 4, call}, instruction{loadWord, 0, 0, argument(sends.flags)},
				instruction{ifAnyBit, 0, 1, fastOpen}, no, instruction{answer, 0, 0, allow})
		}
	}
	return append(f, instruction{answer, 0, 0, allow})
}

// together has the kernel put the filter on every thread at once. For a build
// with cgo, where a call cannot be made on each of them; the service's own
// limits need not allow this one.
func (m machine) together(program uintptr) syscall.Errno {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, setNoNewPrivs, 1, 0); errno != 0 {
		return errno
	}
	const setFilter, everyThread = 1, 1 // SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC
	other, _, errno := syscall.RawSyscall(m.seccomp, setFilter, everyThread, program)
	if errno == 0 && other != 0 { // A thread that would not take it.
		errno = syscall.EBUSY
	}
	return errno
}

// keepIn leaves this process the sockets it is handed, and no way to others.
// Its error says why it could still open connections.
func keepIn() error {
	m, known := machines[runtime.GOARCH]
	if !known {
		return errors.New("not on this processor")
	}
	f := m.filter()
	program := struct {
		size  uint16
		first *instruction
	}{uint16(len(f)), &f[0]}
	_, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, setSeccomp, seccompFilter, uintptr(unsafe.Pointer(&program))) // #nosec G103 -- the kernel reads it during the call
	if errno == syscall.ENOTSUP {
		errno = m.together(uintptr(unsafe.Pointer(&program))) // #nosec G103 -- as above
	}
	runtime.KeepAlive(f)
	if errno != 0 {
		return fmt.Errorf("this kernel does not take the limit: %w", errno)
	}
	return nil
}
