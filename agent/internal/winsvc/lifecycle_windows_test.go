//go:build windows

package winsvc

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/deceptionfield/deceptionfield/agent/internal/state"
)

// These tests register the real DeceptionfieldAgent service, so they run
// only elevated, and refuse to touch a service or task they did not create.

var (
	procQueryServiceConfigW  = advapi32.NewProc("QueryServiceConfigW")
	procQueryServiceConfig2W = advapi32.NewProc("QueryServiceConfig2W")
)

func requireElevated(t *testing.T) {
	t.Helper()
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	var e, n uint32
	if err := syscall.GetTokenInformation(tok, syscall.TokenElevation, (*byte)(unsafe.Pointer(&e)), 4, &n); err != nil {
		t.Fatal(err)
	}
	if e == 0 {
		if os.Getenv("DF_REQUIRE_PRIVILEGED") == "1" {
			t.Fatal("DF_REQUIRE_PRIVILEGED=1, but installing a service needs Administrator")
		}
		t.Skip("installing a service needs Administrator")
	}
}

// requireNoService fails, rather than touch it, when the service exists.
func requireNoService(t *testing.T) {
	t.Helper()
	m, err := connectSCM(false)
	if err != nil {
		t.Fatal(err)
	}
	defer m.closeManager()
	s, err := m.openService(serviceQueryStatus)
	if err == nil {
		s.closeService()
		t.Fatalf("a %s service already exists; this test will not touch it", Name)
	}
	if !errors.Is(err, errServiceDoesNotExist) {
		t.Fatal(err)
	}
}

func taskExists(t *testing.T) bool {
	t.Helper()
	present, err := taskPresent(statErr, schtasks)
	if err != nil {
		t.Fatal(err)
	}
	return present
}

// uninstallAtCleanup is registered before Install, so a failed install that
// left a service behind is still removed. Uninstall of no service is nil.
func uninstallAtCleanup(t *testing.T) {
	t.Cleanup(func() {
		if err := Uninstall(); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
}

// buildAgent builds deceptionfield-agent.exe into a temporary folder.
func buildAgent(t *testing.T) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "deceptionfield-agent.exe")
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", exe,
		"github.com/deceptionfield/deceptionfield/agent/cmd/deceptionfield-agent")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return exe
}

// enrolledDir is a state directory as enrolment leaves it, for a manager
// that never answers.
func enrolledDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := state.Save(state.Config{Manager: "http://127.0.0.1:1", Bind: "127.0.0.1", Dir: dir}); err != nil {
		t.Fatal(err)
	}
	if err := state.SaveCredential(dir, "lifecycle-test-credential"); err != nil {
		t.Fatal(err)
	}
	return dir
}

func goString(p *uint16) string {
	if p == nil {
		return ""
	}
	n := 0
	for *(*uint16)(unsafe.Add(unsafe.Pointer(p), 2*n)) != 0 {
		n++
	}
	return syscall.UTF16ToString(unsafe.Slice(p, n))
}

type installed struct {
	startType, errorControl uint32
	binaryPath, account     string
	displayName             string
	description             string
	delayed, nonCrash       bool
	reset                   time.Duration
	restarts                []time.Duration
}

func queryInstalled(t *testing.T) installed {
	t.Helper()
	m, err := connectSCM(false)
	if err != nil {
		t.Fatal(err)
	}
	defer m.closeManager()
	s, err := m.openService(serviceQueryConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer s.closeService()
	h := s.(*svc).h
	buf := make([]uint64, 1024) // 8 KiB, pointer-aligned
	var need uint32
	size := uintptr(len(buf) * 8)
	if _, err := call(procQueryServiceConfigW, h, uintptr(unsafe.Pointer(&buf[0])), size, uintptr(unsafe.Pointer(&need))); err != nil {
		t.Fatalf("QueryServiceConfigW: %v", err)
	}
	cfg := (*struct {
		serviceType, startType, errorControl uint32
		binaryPathName, loadOrderGroup       *uint16
		tagID                                uint32
		dependencies, startName, displayName *uint16
	})(unsafe.Pointer(&buf[0]))
	got := installed{
		startType: cfg.startType, errorControl: cfg.errorControl,
		binaryPath: goString(cfg.binaryPathName), account: goString(cfg.startName),
		displayName: goString(cfg.displayName),
	}
	config2 := func(level uintptr) unsafe.Pointer {
		b := make([]uint64, 1024)
		if _, err := call(procQueryServiceConfig2W, h, level, uintptr(unsafe.Pointer(&b[0])), size, uintptr(unsafe.Pointer(&need))); err != nil {
			t.Fatalf("QueryServiceConfig2W(%d): %v", level, err)
		}
		return unsafe.Pointer(&b[0])
	}
	got.description = goString((*struct{ d *uint16 })(config2(serviceConfigDescription)).d)
	got.delayed = (*struct{ v uint32 })(config2(serviceConfigDelayedAutoStart)).v != 0
	got.nonCrash = (*struct{ v uint32 })(config2(serviceConfigFailureActionsFlag)).v != 0
	fa := (*failureActions)(config2(serviceConfigFailureActions))
	got.reset = time.Duration(fa.resetPeriod) * time.Second
	for _, a := range unsafe.Slice(fa.actions, fa.count) {
		if a.typ != scActionRestart {
			t.Errorf("failure action type %d; want restart", a.typ)
		}
		got.restarts = append(got.restarts, time.Duration(a.delay)*time.Millisecond)
	}
	return got
}

func TestServiceLifecycle(t *testing.T) {
	requireElevated(t)
	requireNoService(t)
	exe := buildAgent(t)
	dir := enrolledDir(t)
	uninstallAtCleanup(t)
	if err := Install(exe, dir); err != nil {
		t.Fatal(err)
	}

	want, _ := ImagePath(exe, dir)
	got := queryInstalled(t)
	if got.startType != serviceAutoStart || !got.delayed {
		t.Errorf("start type %d, delayed %v; want automatic (delayed)", got.startType, got.delayed)
	}
	if got.account != "LocalSystem" {
		t.Errorf("account %q", got.account)
	}
	if got.binaryPath != want || got.displayName != DisplayName || got.description != Description {
		t.Errorf("path %q, display name %q, description %q", got.binaryPath, got.displayName, got.description)
	}
	if !reflect.DeepEqual(got.restarts, Recovery) || got.reset != ResetPeriod || !got.nonCrash {
		t.Errorf("recovery %v, reset %v, on non-crash %v", got.restarts, got.reset, got.nonCrash)
	}

	if err := Start(); err != nil {
		t.Fatal(err)
	}
	// LocalSystem gives its network decoys a process without rights.
	const apart = "the network decoys run apart, without rights on this host"
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if logged, _ := os.ReadFile(filepath.Join(dir, "agent.log")); strings.Contains(string(logged), apart) {
			break
		} else if time.Now().After(end) {
			t.Errorf("the decoys are not kept apart:\n%s", logged)
			break
		}
	}
	began := time.Now()
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took >= StopWaitHint {
		t.Errorf("stop took %v", took)
	}
	logged, err := os.ReadFile(filepath.Join(dir, "agent.log"))
	if err != nil || !strings.Contains(string(logged), "stopping") {
		t.Errorf("agent.log: %v\n%s", err, logged)
	}

	// Installing again updates the service in place.
	if err := Install(exe, dir); err != nil {
		t.Fatalf("re-install: %v", err)
	}
	if err := Uninstall(); err != nil {
		t.Fatal(err)
	}
	m, err := connectSCM(false)
	if err != nil {
		t.Fatal(err)
	}
	defer m.closeManager()
	if s, err := m.openService(serviceQueryStatus); err == nil {
		s.closeService()
		t.Error("the service remains after uninstall")
	} else if !errors.Is(err, errServiceDoesNotExist) {
		t.Errorf("open after uninstall: %v", err)
	}
}

func TestInstallRemovesLegacyTask(t *testing.T) {
	requireElevated(t)
	requireNoService(t)
	if taskExists(t) {
		t.Fatalf("a %q scheduled task already exists; this test will not touch it", LegacyTask)
	}
	if _, err := schtasks("/Create", "/TN", LegacyTask, "/TR", `cmd.exe /c exit 0`, "/SC", "ONSTART", "/RU", "SYSTEM"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if taskExists(t) {
			schtasks("/Delete", "/TN", LegacyTask, "/F") // only the task this test created
		}
	})
	// The task file lookup must see the task just created, or "removed" below would prove nothing.
	if !taskExists(t) {
		t.Fatalf("the %q scheduled task was created but is not found", LegacyTask)
	}
	exe := filepath.Join(t.TempDir(), "deceptionfield-agent.exe") // never started
	uninstallAtCleanup(t)
	if err := Install(exe, ""); err != nil {
		t.Fatal(err)
	}
	if taskExists(t) {
		t.Error("the scheduled task remains after install")
	}
}
