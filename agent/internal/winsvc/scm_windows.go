//go:build windows

package winsvc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

var (
	advapi32                          = syscall.NewLazyDLL("advapi32.dll")
	procOpenSCManagerW                = advapi32.NewProc("OpenSCManagerW")
	procCreateServiceW                = advapi32.NewProc("CreateServiceW")
	procOpenServiceW                  = advapi32.NewProc("OpenServiceW")
	procChangeServiceConfigW          = advapi32.NewProc("ChangeServiceConfigW")
	procChangeServiceConfig2W         = advapi32.NewProc("ChangeServiceConfig2W")
	procCloseServiceHandle            = advapi32.NewProc("CloseServiceHandle")
	procDeleteService                 = advapi32.NewProc("DeleteService")
	procStartServiceW                 = advapi32.NewProc("StartServiceW")
	procControlService                = advapi32.NewProc("ControlService")
	procQueryServiceStatus            = advapi32.NewProc("QueryServiceStatus")
	procStartServiceCtrlDispatcherW   = advapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerExW = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus              = advapi32.NewProc("SetServiceStatus")
)

const (
	scManagerConnect       = 0x0001
	scManagerCreateService = 0x0002

	serviceQueryConfig  = 0x0001
	serviceChangeConfig = 0x0002
	serviceQueryStatus  = 0x0004
	serviceStart        = 0x0010
	serviceStop         = 0x0020
	accessDelete        = 0x00010000
	serviceAllAccess    = 0x000F01FF

	serviceWin32OwnProcess = 0x00000010
	serviceAutoStart       = 2
	serviceErrorNormal     = 1

	serviceConfigDescription        = 1
	serviceConfigFailureActions     = 2
	serviceConfigDelayedAutoStart   = 3
	serviceConfigFailureActionsFlag = 4
	scActionRestart                 = 1

	serviceControlStop        = 1
	serviceControlInterrogate = 4
	serviceControlShutdown    = 5
	serviceAcceptStop         = 1
	serviceAcceptShutdown     = 4

	errCallNotImplemented        syscall.Errno = 120
	errServiceAlreadyRunning     syscall.Errno = 1056
	errServiceDoesNotExist       syscall.Errno = 1060
	errServiceCannotAcceptCtrl   syscall.Errno = 1061
	errServiceNotActive          syscall.Errno = 1062
	errNotStartedBySCM           syscall.Errno = 1063 // ERROR_FAILED_SERVICE_CONTROLLER_CONNECT
	errServiceSpecificError      syscall.Errno = 1066
	errServiceMarkedForDelete    syscall.Errno = 1072
	errServiceExists             syscall.Errno = 1073
	serviceSpecificExitCodeAgent               = 1
)

// The lifecycle functions talk to the SCM through manager and service, so
// their order and error handling are tested with fakes; the elevated tests
// cover the advapi32 implementations below.
type manager interface {
	createService(imagePath string) (service, error)
	openService(access uint32) (service, error)
	closeManager() error
}

type service interface {
	changeConfig(imagePath string) error
	setDescription(text string) error
	setDelayedAutoStart(on bool) error
	setFailureActions(reset time.Duration, restarts []time.Duration) error
	setFailureActionsOnNonCrash(on bool) error
	start() error
	stop() error
	state() (uint32, error) // SERVICE_STATUS dwCurrentState
	delete() error
	closeService() error
}

type host struct {
	connect          func(create bool) (manager, error)
	removeLegacyTask func() error
	poll             time.Duration
	startTimeout     time.Duration
	stopTimeout      time.Duration
}

var system = host{
	connect:          connectSCM,
	removeLegacyTask: func() error { return removeTask(statErr, schtasks) },
	poll:             250 * time.Millisecond,
	startTimeout:     30 * time.Second,
	stopTimeout:      StopWaitHint + 10*time.Second,
}

// Install registers the service to run exe with state directory dir (the
// default when empty), or updates it in place when it exists: automatic
// (delayed) start, LocalSystem, the description, Recovery on every failure.
// Only then does it remove the Phase 2B scheduled task, so a host is never
// left with neither. It does not start the service.
func Install(exe, dir string) error { return system.install(exe, dir) }

// Uninstall stops and deletes the service; one that is not installed is fine.
func Uninstall() error { return system.uninstall() }

// Start starts the service and waits up to 30 s for it to run.
func Start() error { return system.start() }

// Stop stops the service and waits up to StopWaitHint + 10 s for it to stop.
func Stop() error { return system.stopService() }

func (h host) install(exe, dir string) error {
	imagePath, err := ImagePath(exe, dir)
	if err != nil {
		return err
	}
	if err := h.register(imagePath); err != nil {
		if errors.Is(err, errServiceMarkedForDelete) {
			return fmt.Errorf("service install: a previous uninstall is still pending; close Services and retry: %w", err)
		}
		return fmt.Errorf("service install: %w", err)
	}
	if err := h.removeLegacyTask(); err != nil {
		return fmt.Errorf("service install: registered, but the scheduled task %q remains: %w", LegacyTask, err)
	}
	return nil
}

// register creates the service, or updates it in place when it exists, and
// configures it. A service it has just created and could not configure is
// deleted again, so a failed install leaves none behind; an existing one is
// never deleted.
func (h host) register(imagePath string) error {
	m, err := h.connect(true)
	if err != nil {
		return err
	}
	defer m.closeManager()
	s, err := m.createService(imagePath)
	created := err == nil
	if errors.Is(err, errServiceExists) {
		s, err = m.openService(serviceAllAccess)
	}
	if err != nil {
		return err
	}
	defer s.closeService()
	if !created {
		if err := s.changeConfig(imagePath); err != nil {
			return err
		}
	}
	if err := configure(s); err != nil {
		if created {
			if derr := s.delete(); derr != nil {
				return errors.Join(err, fmt.Errorf("delete the half-configured service: %w", derr))
			}
		}
		return err
	}
	return nil
}

func configure(s service) error {
	if err := s.setDescription(Description); err != nil {
		return err
	}
	if err := s.setDelayedAutoStart(true); err != nil {
		return err
	}
	if err := s.setFailureActions(ResetPeriod, Recovery); err != nil {
		return err
	}
	return s.setFailureActionsOnNonCrash(true)
}

func (h host) uninstall() error {
	err := h.withService(false, opener(serviceQueryStatus|serviceStop|accessDelete), func(s service) error {
		if err := h.stopAndWait(s); err != nil {
			return err
		}
		if err := s.delete(); err != nil && !errors.Is(err, errServiceMarkedForDelete) {
			return err
		}
		return nil
	})
	if errors.Is(err, errServiceDoesNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("service uninstall: %w", err)
	}
	return nil
}

func (h host) start() error {
	err := h.withService(false, opener(serviceStart|serviceQueryStatus), func(s service) error {
		if err := s.start(); err != nil && !errors.Is(err, errServiceAlreadyRunning) {
			return err
		}
		got, err := h.wait(s, Running, h.startTimeout)
		if err != nil {
			return err
		}
		if got == Stopped.Win32() {
			return errors.New("the agent stopped while starting; see agent.log in its state directory")
		}
		return nil
	})
	return lifecycleErr("start", err)
}

func (h host) stopService() error {
	err := h.withService(false, opener(serviceStop|serviceQueryStatus), h.stopAndWait)
	return lifecycleErr("stop", err)
}

func lifecycleErr(op string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errServiceDoesNotExist):
		return fmt.Errorf("service %s: %s is not installed", op, Name)
	default:
		return fmt.Errorf("service %s: %w", op, err)
	}
}

func opener(access uint32) func(manager) (service, error) {
	return func(m manager) (service, error) { return m.openService(access) }
}

// withService connects, opens a service with open, runs use and closes both.
func (h host) withService(create bool, open func(manager) (service, error), use func(service) error) error {
	m, err := h.connect(create)
	if err != nil {
		return err
	}
	defer m.closeManager()
	s, err := open(m)
	if s != nil {
		defer s.closeService()
	}
	if err != nil {
		return err
	}
	return use(s)
}

// stopAndWait stops s unless it is already stopped. A service still starting
// refuses the stop (ERROR_SERVICE_CANNOT_ACCEPT_CTRL): it is given the start
// timeout to run, then asked once more.
func (h host) stopAndWait(s service) error {
	err := s.stop()
	if errors.Is(err, errServiceCannotAcceptCtrl) {
		got, werr := h.wait(s, Running, h.startTimeout)
		if werr != nil {
			return errors.Join(err, werr)
		}
		if got == Stopped.Win32() {
			return nil
		}
		err = s.stop()
	}
	if err != nil {
		if errors.Is(err, errServiceNotActive) {
			return nil
		}
		return err
	}
	_, err = h.wait(s, Stopped, h.stopTimeout)
	return err
}

// wait polls s until it reaches want or stops, and returns the state seen.
func (h host) wait(s service, want State, timeout time.Duration) (uint32, error) {
	deadline := time.Now().Add(timeout)
	for {
		got, err := s.state()
		if err != nil {
			return 0, err
		}
		if got == want.Win32() || got == Stopped.Win32() {
			return got, nil
		}
		if time.Now().After(deadline) {
			return got, fmt.Errorf("still %s after %v", stateName(got), timeout)
		}
		time.Sleep(h.poll)
	}
}

func stateName(win32 uint32) string {
	for _, s := range []State{Stopped, StartPending, Running, StopPending} {
		if s.Win32() == win32 {
			return string(s)
		}
	}
	return fmt.Sprintf("in state %d", win32)
}

// removeTask deletes the Phase 2B scheduled task. stat is os.Stat on a path
// (its error only); run runs schtasks.exe (arguments → output). An absent
// task is fine; a running one is ended first.
func removeTask(stat func(string) error, run func(args ...string) (string, error)) error {
	present, err := taskPresent(stat, run)
	if err != nil {
		return fmt.Errorf("could not tell whether the scheduled task %q exists: %w", LegacyTask, err)
	}
	if !present {
		return nil
	}
	_, _ = run("/End", "/TN", LegacyTask) // fails when it is not running
	_, err = run("/Delete", "/TN", LegacyTask, "/F")
	return err
}

// taskPresent looks for LegacyTask's file in the task store, which does not
// depend on the system language (install runs elevated, so it is readable).
// Only when that check fails for another reason than "not exist" does it
// list every task, which one corrupt unrelated task can make fail.
// "/Query /TN" is no help: it fails the same way for an absent task and
// for any other error, with a message in the system language.
func taskPresent(stat func(string) error, run func(args ...string) (string, error)) (bool, error) {
	switch err := stat(legacyTaskFile()); {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	}
	out, err := run("/Query", "/FO", "CSV", "/NH")
	if err != nil {
		return false, err
	}
	want := strings.ToLower(`"\` + LegacyTask + `",`) // task names ignore case
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), want) {
			return true, nil
		}
	}
	return false, nil
}

// legacyTaskFile is where Task Scheduler keeps the root-folder task.
func legacyTaskFile() string {
	return filepath.Join(systemRoot(), "System32", "Tasks", LegacyTask)
}

func systemRoot() string {
	if root := os.Getenv("SystemRoot"); root != "" {
		return root
	}
	return `C:\Windows`
}

func statErr(name string) error {
	_, err := os.Stat(name)
	return err
}

func schtasks(args ...string) (string, error) {
	out, err := exec.Command(filepath.Join(systemRoot(), "System32", "schtasks.exe"), args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("schtasks %s: %w: %s", args[0], err, bytes.TrimSpace(out))
	}
	return string(out), nil
}

// call invokes p and turns a zero result into its last error.
func call(p *syscall.LazyProc, args ...uintptr) (uintptr, error) {
	r, _, err := p.Call(args...)
	if r == 0 {
		if errno, ok := err.(syscall.Errno); ok && errno != 0 {
			return 0, errno
		}
		return 0, syscall.EINVAL
	}
	return r, nil
}

func utf16(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		panic(err) // only constants and ImagePath output, which hold no NUL
	}
	return p
}

type scm struct{ h uintptr }

func connectSCM(create bool) (manager, error) {
	access := uintptr(scManagerConnect)
	if create {
		access |= scManagerCreateService
	}
	h, err := call(procOpenSCManagerW, 0, 0, access)
	if err != nil {
		return nil, fmt.Errorf("OpenSCManagerW: %w", err)
	}
	return &scm{h: h}, nil
}

func (m *scm) createService(imagePath string) (service, error) {
	h, err := call(procCreateServiceW, m.h,
		uintptr(unsafe.Pointer(utf16(Name))), uintptr(unsafe.Pointer(utf16(DisplayName))),
		serviceAllAccess, serviceWin32OwnProcess, serviceAutoStart, serviceErrorNormal,
		uintptr(unsafe.Pointer(utf16(imagePath))),
		0, 0, 0, // no load order group, tag or dependencies
		0, 0) // LocalSystem
	if err != nil {
		return nil, err
	}
	return &svc{h: h}, nil
}

func (m *scm) openService(access uint32) (service, error) {
	h, err := call(procOpenServiceW, m.h, uintptr(unsafe.Pointer(utf16(Name))), uintptr(access))
	if err != nil {
		return nil, err
	}
	return &svc{h: h}, nil
}

func (m *scm) closeManager() error {
	_, err := call(procCloseServiceHandle, m.h)
	return err
}

type svc struct{ h uintptr }

func (s *svc) changeConfig(imagePath string) error {
	noDependencies := []uint16{0, 0}
	_, err := call(procChangeServiceConfigW, s.h,
		serviceWin32OwnProcess, serviceAutoStart, serviceErrorNormal,
		uintptr(unsafe.Pointer(utf16(imagePath))),
		uintptr(unsafe.Pointer(utf16(""))), // no load order group
		0,
		uintptr(unsafe.Pointer(&noDependencies[0])),
		uintptr(unsafe.Pointer(utf16("LocalSystem"))),
		uintptr(unsafe.Pointer(utf16(""))),
		uintptr(unsafe.Pointer(utf16(DisplayName))))
	if err != nil {
		return fmt.Errorf("ChangeServiceConfigW: %w", err)
	}
	return nil
}

func (s *svc) config2(level uintptr, info unsafe.Pointer) error {
	if _, err := call(procChangeServiceConfig2W, s.h, level, uintptr(info)); err != nil {
		return fmt.Errorf("ChangeServiceConfig2W(%d): %w", level, err)
	}
	return nil
}

func boolToUint32(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

func (s *svc) setDescription(text string) error {
	info := struct{ description *uint16 }{utf16(text)}
	return s.config2(serviceConfigDescription, unsafe.Pointer(&info))
}

func (s *svc) setDelayedAutoStart(on bool) error {
	info := struct{ delayed uint32 }{boolToUint32(on)}
	return s.config2(serviceConfigDelayedAutoStart, unsafe.Pointer(&info))
}

// scAction is SC_ACTION; failureActions is SERVICE_FAILURE_ACTIONSW.
type scAction struct {
	typ   uint32
	delay uint32 // milliseconds
}

type failureActions struct {
	resetPeriod uint32 // seconds
	rebootMsg   *uint16
	command     *uint16
	count       uint32
	actions     *scAction
}

func (s *svc) setFailureActions(reset time.Duration, restarts []time.Duration) error {
	actions := make([]scAction, len(restarts))
	for i, d := range restarts {
		actions[i] = scAction{typ: scActionRestart, delay: uint32(d / time.Millisecond)}
	}
	info := failureActions{resetPeriod: uint32(reset / time.Second), count: uint32(len(actions))}
	if len(actions) > 0 {
		info.actions = &actions[0]
	}
	return s.config2(serviceConfigFailureActions, unsafe.Pointer(&info))
}

func (s *svc) setFailureActionsOnNonCrash(on bool) error {
	info := struct{ onNonCrash uint32 }{boolToUint32(on)}
	return s.config2(serviceConfigFailureActionsFlag, unsafe.Pointer(&info))
}

func (s *svc) start() error {
	_, err := call(procStartServiceW, s.h, 0, 0)
	return err
}

func (s *svc) stop() error {
	var st serviceStatus
	_, err := call(procControlService, s.h, serviceControlStop, uintptr(unsafe.Pointer(&st)))
	return err
}

func (s *svc) state() (uint32, error) {
	var st serviceStatus
	if _, err := call(procQueryServiceStatus, s.h, uintptr(unsafe.Pointer(&st))); err != nil {
		return 0, fmt.Errorf("QueryServiceStatus: %w", err)
	}
	return st.currentState, nil
}

func (s *svc) delete() error {
	_, err := call(procDeleteService, s.h)
	return err
}

func (s *svc) closeService() error {
	_, err := call(procCloseServiceHandle, s.h)
	return err
}

// serviceStatus is SERVICE_STATUS.
type serviceStatus struct {
	serviceType             uint32
	currentState            uint32
	controlsAccepted        uint32
	win32ExitCode           uint32
	serviceSpecificExitCode uint32
	checkPoint              uint32
	waitHint                uint32
}

// toWin32 is the SERVICE_STATUS for s. checkpoint advances through each
// pending state and resets otherwise. A failed stop carries
// ERROR_SERVICE_SPECIFIC_ERROR, so the SCM applies the recovery actions.
func toWin32(s Status, checkpoint *uint32) serviceStatus {
	st := serviceStatus{serviceType: serviceWin32OwnProcess, currentState: s.State.Win32()}
	switch s.State {
	case StartPending, StopPending:
		*checkpoint++
		st.checkPoint = *checkpoint
		st.waitHint = uint32(s.WaitHint / time.Millisecond)
	case Running:
		*checkpoint = 0
		st.controlsAccepted = serviceAcceptStop | serviceAcceptShutdown
	default:
		*checkpoint = 0
	}
	if s.Failed {
		st.win32ExitCode = uint32(errServiceSpecificError)
		st.serviceSpecificExitCode = serviceSpecificExitCodeAgent
	}
	return st
}

// dispatch is the one service this process runs.
type dispatch struct {
	run        func(context.Context) error
	ctl        atomic.Pointer[Controller]
	handle     uintptr
	checkpoint uint32
	mu         sync.Mutex
	err        error
}

var (
	active atomic.Pointer[dispatch]
	// The callbacks are created once: syscall.NewCallback never frees one.
	serviceMainCallback = syscall.NewCallback(serviceMain)
	ctrlHandlerCallback = syscall.NewCallback(ctrlHandler)
)

// Dispatch runs run as the service when the SCM started this process, and
// returns once it has stopped: nil after a requested stop, an error when run
// failed or returned unasked. Outside the SCM it returns ErrNotService.
func Dispatch(run func(context.Context) error) error {
	d := &dispatch{run: run}
	if !active.CompareAndSwap(nil, d) {
		return errors.New("winsvc: already dispatching")
	}
	defer active.Store(nil)
	table := [2]struct {
		name *uint16
		proc uintptr
	}{{utf16(Name), serviceMainCallback}, {}}
	if _, err := call(procStartServiceCtrlDispatcherW, uintptr(unsafe.Pointer(&table[0]))); err != nil {
		if errors.Is(err, errNotStartedBySCM) {
			return ErrNotService
		}
		return fmt.Errorf("winsvc: StartServiceCtrlDispatcherW: %w", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.err
}

// serviceMain is the ServiceMain the dispatcher calls on its own thread.
func serviceMain(argc, argv uintptr) uintptr {
	d := active.Load()
	if d == nil {
		return 0
	}
	ctl := NewController(d.run, d.report)
	d.ctl.Store(ctl)
	h, err := call(procRegisterServiceCtrlHandlerExW, uintptr(unsafe.Pointer(utf16(Name))), ctrlHandlerCallback, 0)
	if err != nil {
		d.setErr(fmt.Errorf("winsvc: RegisterServiceCtrlHandlerExW: %w", err))
		return 0
	}
	d.handle = h
	if ctl.Serve() {
		d.setErr(errors.New("winsvc: the agent failed or exited unasked; the SCM applies the recovery actions"))
	}
	return 0
}

func (d *dispatch) setErr(err error) {
	d.mu.Lock()
	d.err = err
	d.mu.Unlock()
}

// report runs on the Serve goroutine only.
func (d *dispatch) report(s Status) {
	st := toWin32(s, &d.checkpoint)
	if _, err := call(procSetServiceStatus, d.handle, uintptr(unsafe.Pointer(&st))); err != nil {
		log.Printf("winsvc: SetServiceStatus(%s): %v", s.State, err)
	}
}

// ctrlHandler is the HandlerEx: STOP and SHUTDOWN ask the controller to stop.
func ctrlHandler(control, eventType, eventData, handlerContext uintptr) uintptr {
	switch uint32(control) {
	case serviceControlStop, serviceControlShutdown:
		if d := active.Load(); d != nil {
			if c := d.ctl.Load(); c != nil {
				c.Stop()
			}
		}
		return 0
	case serviceControlInterrogate:
		return 0
	}
	return uintptr(errCallNotImplemented)
}
