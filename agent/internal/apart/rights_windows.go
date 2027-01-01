package apart

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
)

// On Windows the decoys run as LOCAL SERVICE with every privilege taken out of
// its token (SeImpersonatePrivilege above all, which leads back to SYSTEM), at
// low integrity, so it cannot touch other programs of that account or write
// where they do, and in a job that lets it start no other program. Listening
// on any port needs no right there: it opens its sockets itself.

const (
	rootDir = `C:\`

	system       = "S-1-5-18"
	localService = "S-1-5-19"
	lowIntegrity = "S-1-16-4096"

	logonService         = 5
	disableMaxPrivilege  = 1
	tokenIntegrityLevel  = 25
	groupIntegrity       = 0x20
	createNoWindow       = 0x08000000
	jobExtendedLimits    = 9
	jobActiveProcess     = 0x00000008
	jobKillOnClose       = 0x00002000
	processSetQuota      = 0x0100
	processTerminateFlag = 0x0001
)

var (
	advapi32              = syscall.NewLazyDLL("advapi32.dll")
	kernel32              = syscall.NewLazyDLL("kernel32.dll")
	logonUser             = advapi32.NewProc("LogonUserW")
	createRestrictedToken = advapi32.NewProc("CreateRestrictedToken")
	setTokenInformation   = advapi32.NewProc("SetTokenInformation")
	createJobObject       = kernel32.NewProc("CreateJobObjectW")
	setJobInformation     = kernel32.NewProc("SetInformationJobObject")
	assignToJob           = kernel32.NewProc("AssignProcessToJobObject")
)

// environment: Winsock does not start without SystemRoot.
func environment() []string { return []string{"SystemRoot=" + os.Getenv("SystemRoot")} }

func account() (string, error) {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String()
}

// able says why the decoys cannot be kept apart here.
func able() error {
	if who, err := account(); err != nil || who != system {
		return errors.New("it does not run as the Windows service")
	}
	return nil
}

// dropRights makes sure the agent gave this process none: a Windows process
// cannot change its own account.
func dropRights() error {
	if who, err := account(); err != nil || who != localService {
		return fmt.Errorf("their process runs as %s", who)
	}
	return nil
}

type sidAndAttributes struct {
	sid        *syscall.SID
	attributes uint32
}

// weakToken is LOCAL SERVICE's, without privileges and at low integrity.
func weakToken() (syscall.Token, error) {
	name, domain := utf16("LOCAL SERVICE"), utf16("NT AUTHORITY")
	var full, weak syscall.Token
	if ok, _, err := logonUser.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(domain)), 0, logonService, 0,
		uintptr(unsafe.Pointer(&full))); ok == 0 {
		return 0, fmt.Errorf("LOCAL SERVICE: %w", err)
	}
	defer full.Close()
	if ok, _, err := createRestrictedToken.Call(uintptr(full), disableMaxPrivilege, 0, 0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&weak))); ok == 0 {
		return 0, fmt.Errorf("privileges: %w", err)
	}
	sid, err := syscall.StringToSid(lowIntegrity)
	if err != nil {
		weak.Close()
		return 0, err
	}
	label := sidAndAttributes{sid, groupIntegrity}
	if ok, _, err := setTokenInformation.Call(uintptr(weak), tokenIntegrityLevel, uintptr(unsafe.Pointer(&label)),
		unsafe.Sizeof(label)+uintptr(sid.Len())); ok == 0 {
		weak.Close()
		return 0, fmt.Errorf("integrity: %w", err)
	}
	return weak, nil
}

func utf16(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

// jobLimits is JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
type jobLimits struct {
	perProcessUserTime, perJobUserTime int64
	flags                              uint32
	minWorkingSet, maxWorkingSet       uintptr
	activeProcesses                    uint32
	affinity                           uintptr
	priority, scheduling               uint32
	io                                 [6]uint64
	processMemory, jobMemory           uintptr
	peakProcess, peakJob               uintptr
}

// confine puts the process in a job of its own: it may start no other, and
// ends when the job is closed, also when this agent is killed.
func confine(pid int) (syscall.Handle, error) {
	job, _, err := createJobObject.Call(0, 0)
	if job == 0 {
		return 0, err
	}
	limits := jobLimits{flags: jobActiveProcess | jobKillOnClose, activeProcesses: 1}
	if ok, _, err := setJobInformation.Call(job, jobExtendedLimits, uintptr(unsafe.Pointer(&limits)), unsafe.Sizeof(limits)); ok == 0 {
		syscall.CloseHandle(syscall.Handle(job))
		return 0, err
	}
	p, err := syscall.OpenProcess(processSetQuota|processTerminateFlag, false, uint32(pid)) // #nosec G115 -- a process id
	if err != nil {
		syscall.CloseHandle(syscall.Handle(job))
		return 0, err
	}
	defer syscall.CloseHandle(p)
	if ok, _, err := assignToJob.Call(job, uintptr(p)); ok == 0 {
		syscall.CloseHandle(syscall.Handle(job))
		return 0, err
	}
	return syscall.Handle(job), nil
}

type pipes struct {
	io.Reader
	io.Writer
	close func()
}

func (p pipes) Close() error {
	p.close()
	return nil
}

func start(cmd *exec.Cmd) (io.ReadWriteCloser, *net.UnixConn, error) {
	token, err := weakToken()
	if err != nil {
		return nil, nil, err
	}
	defer token.Close()
	cmd.SysProcAttr = &syscall.SysProcAttr{Token: token, HideWindow: true, CreationFlags: createNoWindow}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	job, err := confine(cmd.Process.Pid)
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return nil, nil, fmt.Errorf("their job: %w", err)
	}
	var once = make(chan struct{}, 1)
	once <- struct{}{}
	return pipes{out, in, func() {
		select {
		case <-once:
			syscall.CloseHandle(job)
		default:
		}
		in.Close()
		out.Close()
	}}, nil, nil
}

// inherited is what start gave this process: its standard input and output.
func inherited() (io.ReadWriteCloser, *net.UnixConn, error) {
	return pipes{os.Stdin, os.Stdout, func() { os.Stdin.Close(); os.Stdout.Close() }}, nil, nil
}

func open(*net.UnixConn, listener.Socket) error { return errors.ErrUnsupported }

func receive(*net.UnixConn) (*os.File, error) { return nil, errors.ErrUnsupported }

// end ends the decoys' process, which the service may: it is LocalSystem.
func end(p *os.Process) { p.Kill() }
