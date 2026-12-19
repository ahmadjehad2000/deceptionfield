//go:build windows

package winsvc

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// fakeSCM stands in for the service control manager: it records every call
// in order and fails the ones named in fail.
type fakeSCM struct {
	calls    []string
	exists   bool             // createService finds the service already there
	absent   bool             // openService finds no service
	fail     map[string]error // call name → error
	states   []uint32         // successive state() results; the last repeats
	stopErrs []error          // successive stop() results after fail
}

func (f *fakeSCM) do(call string) error {
	f.calls = append(f.calls, call)
	return f.fail[strings.Fields(call)[0]]
}

func (f *fakeSCM) connect(create bool) (manager, error) {
	return f, f.do(fmt.Sprintf("connect %v", create))
}

func (f *fakeSCM) createService(imagePath string) (service, error) {
	if err := f.do("create " + imagePath); err != nil {
		return nil, err
	}
	if f.exists {
		return nil, errServiceExists
	}
	return f, nil
}

func (f *fakeSCM) openService(access uint32) (service, error) {
	if err := f.do("open"); err != nil {
		return nil, err
	}
	if f.absent {
		return nil, errServiceDoesNotExist
	}
	return f, nil
}

func (f *fakeSCM) closeManager() error { f.calls = append(f.calls, "closeManager"); return nil }

func (f *fakeSCM) changeConfig(imagePath string) error { return f.do("changeConfig " + imagePath) }
func (f *fakeSCM) setDescription(text string) error    { return f.do("description " + text) }
func (f *fakeSCM) setDelayedAutoStart(on bool) error {
	return f.do(fmt.Sprintf("delayed %v", on))
}
func (f *fakeSCM) setFailureActions(reset time.Duration, restarts []time.Duration) error {
	return f.do(fmt.Sprintf("failureActions %v %v", reset, restarts))
}
func (f *fakeSCM) setFailureActionsOnNonCrash(on bool) error {
	return f.do(fmt.Sprintf("nonCrash %v", on))
}
func (f *fakeSCM) start() error { return f.do("start") }
func (f *fakeSCM) stop() error {
	if err := f.do("stop"); err != nil {
		return err
	}
	if len(f.stopErrs) == 0 {
		return nil
	}
	err := f.stopErrs[0]
	f.stopErrs = f.stopErrs[1:]
	return err
}
func (f *fakeSCM) delete() error { return f.do("delete") }
func (f *fakeSCM) closeService() error {
	f.calls = append(f.calls, "closeService")
	return nil
}
func (f *fakeSCM) state() (uint32, error) {
	if err := f.fail["state"]; err != nil {
		return 0, err
	}
	s := f.states[0]
	if len(f.states) > 1 {
		f.states = f.states[1:]
	}
	return s, nil
}

func (f *fakeSCM) host(legacy func() error) host {
	if legacy == nil {
		legacy = func() error { f.calls = append(f.calls, "removeLegacyTask"); return nil }
	}
	return host{
		connect:          f.connect,
		removeLegacyTask: legacy,
		poll:             time.Millisecond,
		startTimeout:     50 * time.Millisecond,
		stopTimeout:      50 * time.Millisecond,
	}
}

const testExe = `C:\Program Files\Deceptionfield\deceptionfield-agent.exe`

var testImage = `"` + testExe + `" service run --dir "C:\state"`

func configured() []string {
	return []string{
		"description " + Description,
		"delayed true",
		"failureActions 24h0m0s [1m0s 1m0s 1m0s 5m0s]",
		"nonCrash true",
	}
}

func checkCalls(t *testing.T, f *fakeSCM, want []string) {
	t.Helper()
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("calls\n got %q\nwant %q", f.calls, want)
	}
}

func TestInstallCreatesConfiguresThenRemovesLegacyTask(t *testing.T) {
	f := &fakeSCM{}
	if err := f.host(nil).install(testExe, `C:\state`); err != nil {
		t.Fatal(err)
	}
	want := append([]string{"connect true", "create " + testImage}, configured()...)
	want = append(want, "closeService", "closeManager", "removeLegacyTask")
	checkCalls(t, f, want)
}

func TestInstallUpdatesAnExistingService(t *testing.T) {
	f := &fakeSCM{exists: true}
	if err := f.host(nil).install(testExe, `C:\state`); err != nil {
		t.Fatal(err)
	}
	want := append([]string{"connect true", "create " + testImage, "open", "changeConfig " + testImage}, configured()...)
	want = append(want, "closeService", "closeManager", "removeLegacyTask")
	checkCalls(t, f, want)
}

func has(calls []string, call string) bool {
	for _, c := range calls {
		if c == call {
			return true
		}
	}
	return false
}

func TestInstallDeletesAFreshServiceWhenConfigFails(t *testing.T) {
	boom := errors.New("access denied")
	for _, step := range []string{"description", "delayed", "failureActions", "nonCrash"} {
		f := &fakeSCM{fail: map[string]error{step: boom}}
		err := f.host(nil).install(testExe, `C:\state`)
		if !errors.Is(err, boom) {
			t.Errorf("%s failing: %v", step, err)
		}
		if !has(f.calls, "delete") {
			t.Errorf("%s failing: the service just created was not deleted: %q", step, f.calls)
		}
		if has(f.calls, "removeLegacyTask") {
			t.Errorf("%s failing: legacy task removed anyway: %q", step, f.calls)
		}
	}
	// A failed delete is reported with the configure error.
	gone := errors.New("delete denied")
	f := &fakeSCM{fail: map[string]error{"nonCrash": boom, "delete": gone}}
	if err := f.host(nil).install(testExe, `C:\state`); !errors.Is(err, boom) || !errors.Is(err, gone) {
		t.Errorf("delete failing too: %v", err)
	}
}

func TestInstallNeverDeletesAnExistingService(t *testing.T) {
	boom := errors.New("access denied")
	for _, step := range []string{"open", "changeConfig", "description", "delayed", "failureActions", "nonCrash"} {
		f := &fakeSCM{exists: true, fail: map[string]error{step: boom}}
		if err := f.host(nil).install(testExe, `C:\state`); !errors.Is(err, boom) {
			t.Errorf("%s failing: %v", step, err)
		}
		if has(f.calls, "delete") || has(f.calls, "removeLegacyTask") {
			t.Errorf("%s failing on update in place: %q", step, f.calls)
		}
	}
	for _, step := range []string{"connect", "create"} {
		f := &fakeSCM{fail: map[string]error{step: boom}}
		if err := f.host(nil).install(testExe, `C:\state`); !errors.Is(err, boom) {
			t.Errorf("%s failing: %v", step, err)
		}
		if has(f.calls, "delete") || has(f.calls, "removeLegacyTask") {
			t.Errorf("%s failing: %q", step, f.calls)
		}
	}
}

func TestInstallWhileMarkedForDelete(t *testing.T) {
	f := &fakeSCM{fail: map[string]error{"create": errServiceMarkedForDelete}}
	err := f.host(nil).install(testExe, `C:\state`)
	if !errors.Is(err, errServiceMarkedForDelete) || !strings.Contains(err.Error(), "a previous uninstall is still pending; close Services and retry") {
		t.Fatalf("install: %v", err)
	}
}

func TestUninstallRetriesAStopRefusedWhileStarting(t *testing.T) {
	f := &fakeSCM{
		stopErrs: []error{errServiceCannotAcceptCtrl, nil},
		states:   []uint32{StartPending.Win32(), Running.Win32(), StopPending.Win32(), Stopped.Win32()},
	}
	if err := f.host(nil).uninstall(); err != nil {
		t.Fatal(err)
	}
	checkCalls(t, f, []string{"connect false", "open", "stop", "stop", "delete", "closeService", "closeManager"})
	// Refused twice: an error, and nothing deleted.
	f = &fakeSCM{stopErrs: []error{errServiceCannotAcceptCtrl, errServiceCannotAcceptCtrl}, states: []uint32{Running.Win32()}}
	if err := f.host(nil).uninstall(); !errors.Is(err, errServiceCannotAcceptCtrl) || has(f.calls, "delete") {
		t.Fatalf("uninstall: %v, %q", err, f.calls)
	}
}

func TestReportLogsSetServiceStatusFailure(t *testing.T) {
	var buf strings.Builder
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	(&dispatch{}).report(Status{State: Running}) // no handle: SetServiceStatus fails
	if !strings.Contains(buf.String(), "SetServiceStatus") {
		t.Fatalf("logged %q", buf.String())
	}
}

func TestInstallReportsLegacyTaskFailure(t *testing.T) {
	f := &fakeSCM{}
	boom := errors.New("schtasks failed")
	if err := f.host(func() error { return boom }).install(testExe, `C:\state`); !errors.Is(err, boom) {
		t.Fatalf("install: %v", err)
	}
}

func TestInstallRefusesQuotedPath(t *testing.T) {
	f := &fakeSCM{}
	if err := f.host(nil).install(`C:\a"b.exe`, ""); err == nil {
		t.Fatal("installed a quoted path")
	}
	checkCalls(t, f, nil)
}

func TestUninstallAbsentIsNil(t *testing.T) {
	f := &fakeSCM{absent: true}
	if err := f.host(nil).uninstall(); err != nil {
		t.Fatal(err)
	}
	checkCalls(t, f, []string{"connect false", "open", "closeManager"})
}

func TestUninstallStopsThenDeletes(t *testing.T) {
	f := &fakeSCM{states: []uint32{Running.Win32(), StopPending.Win32(), Stopped.Win32()}}
	if err := f.host(nil).uninstall(); err != nil {
		t.Fatal(err)
	}
	checkCalls(t, f, []string{"connect false", "open", "stop", "delete", "closeService", "closeManager"})
}

func TestUninstallMarkedForDeleteIsNil(t *testing.T) {
	f := &fakeSCM{states: []uint32{Stopped.Win32()}, fail: map[string]error{"delete": errServiceMarkedForDelete}}
	if err := f.host(nil).uninstall(); err != nil {
		t.Fatal(err)
	}
}

func TestStartWaitsForRunning(t *testing.T) {
	f := &fakeSCM{states: []uint32{StartPending.Win32(), StartPending.Win32(), Running.Win32()}}
	if err := f.host(nil).start(); err != nil {
		t.Fatal(err)
	}
	checkCalls(t, f, []string{"connect false", "open", "start", "closeService", "closeManager"})
}

func TestStartAlreadyRunningIsNil(t *testing.T) {
	f := &fakeSCM{states: []uint32{Running.Win32()}, fail: map[string]error{"start": errServiceAlreadyRunning}}
	if err := f.host(nil).start(); err != nil {
		t.Fatal(err)
	}
}

func TestStartReportsAnAgentThatStops(t *testing.T) {
	f := &fakeSCM{states: []uint32{StartPending.Win32(), Stopped.Win32()}}
	if err := f.host(nil).start(); err == nil || !strings.Contains(err.Error(), "agent.log") {
		t.Fatalf("start: %v", err)
	}
}

func TestStartTimesOut(t *testing.T) {
	f := &fakeSCM{states: []uint32{StartPending.Win32()}}
	if err := f.host(nil).start(); err == nil || !strings.Contains(err.Error(), "still start_pending") {
		t.Fatalf("start: %v", err)
	}
}

func TestStartNotInstalled(t *testing.T) {
	f := &fakeSCM{absent: true}
	if err := f.host(nil).start(); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("start: %v", err)
	}
}

func TestStopWaitsForStopped(t *testing.T) {
	f := &fakeSCM{states: []uint32{StopPending.Win32(), Stopped.Win32()}}
	if err := f.host(nil).stopService(); err != nil {
		t.Fatal(err)
	}
	checkCalls(t, f, []string{"connect false", "open", "stop", "closeService", "closeManager"})
}

func TestStopNotActiveIsNil(t *testing.T) {
	f := &fakeSCM{states: []uint32{Stopped.Win32()}, fail: map[string]error{"stop": errServiceNotActive}}
	if err := f.host(nil).stopService(); err != nil {
		t.Fatal(err)
	}
}

func TestStopTimesOut(t *testing.T) {
	f := &fakeSCM{states: []uint32{StopPending.Win32()}}
	if err := f.host(nil).stopService(); err == nil || !strings.Contains(err.Error(), "still stop_pending") {
		t.Fatalf("stop: %v", err)
	}
}

func TestSystemTimeouts(t *testing.T) {
	if system.startTimeout != 30*time.Second {
		t.Errorf("start timeout %v", system.startTimeout)
	}
	if system.stopTimeout != StopWaitHint+10*time.Second {
		t.Errorf("stop timeout %v", system.stopTimeout)
	}
}

func TestRemoveTask(t *testing.T) {
	const listed = "\"\\Microsoft\\Other\",\"N/A\",\"Ready\"\r\n\"\\DECEPTIONFIELD AGENT\",\"N/A\",\"Running\"\r\n"
	var got []string
	run := func(list string, listErr error, fail string) func(args ...string) (string, error) {
		return func(args ...string) (string, error) {
			got = append(got, strings.Join(args, " "))
			if args[0] == "/Query" {
				return list, listErr
			}
			if args[0] == fail {
				return "", errors.New("exit status 1")
			}
			return "", nil
		}
	}
	// stat stands in for os.Stat on the task file; the listing is used only
	// when it fails for a reason other than "not exist".
	var statted []string
	stat := func(err error) func(string) error {
		return func(p string) error { statted = append(statted, p); return err }
	}
	unreadable := stat(errors.New("access denied"))
	query := "/Query /FO CSV /NH"
	end := "/End /TN Deceptionfield Agent"
	del := "/Delete /TN Deceptionfield Agent /F"

	// The task file decides, without the listing (one corrupt unrelated
	// task would make the listing fail).
	if err := removeTask(stat(fmt.Errorf("stat: %w", os.ErrNotExist)), run("", errors.New("listing must not run"), "")); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 || len(statted) != 1 || statted[0] != legacyTaskFile() {
		t.Fatalf("absent file: ran %q, statted %q", got, statted)
	}
	got = nil
	if err := removeTask(stat(nil), run("", errors.New("listing must not run"), "/End")); err != nil {
		t.Fatal(err)
	}
	if want := []string{end, del}; !reflect.DeepEqual(got, want) {
		t.Fatalf("present file: %q", got)
	}

	// The file check failed: fall back to the listing. Absent: only the
	// listing runs. A task in a folder, or with a longer name, is not it.
	got = nil
	if err := removeTask(unreadable, run("\"\\deceptionfield agent 2\",\"N/A\",\"Ready\"\r\n"+"\"\\Other\\Deceptionfield Agent\",\"N/A\",\"Ready\"\r\n\"\\Deceptionfield Agent 2\",\"N/A\",\"Ready\"\r\n", nil, "")); err != nil {
		t.Fatal(err)
	}
	if want := []string{query}; !reflect.DeepEqual(got, want) {
		t.Fatalf("absent: %q", got)
	}
	// A listing that fails is an error naming the task, not "absent".
	got = nil
	err := removeTask(unreadable, run("", errors.New("access denied"), ""))
	if err == nil || !strings.Contains(err.Error(), `"Deceptionfield Agent"`) {
		t.Fatalf("listing failed: %v", err)
	}
	// Present and not running: /End failing is fine; /Delete runs.
	got = nil
	if err := removeTask(unreadable, run(listed, nil, "/End")); err != nil {
		t.Fatal(err)
	}
	if want := []string{query, end, del}; !reflect.DeepEqual(got, want) {
		t.Fatalf("present: %q", got)
	}
	// A failed delete is an error.
	if err := removeTask(unreadable, run(listed, nil, "/Delete")); err == nil {
		t.Fatal("a failed delete was ignored")
	}
}

func TestLegacyTaskFile(t *testing.T) {
	t.Setenv("SystemRoot", `D:\Win`)
	if got, want := legacyTaskFile(), `D:\Win\System32\Tasks\Deceptionfield Agent`; got != want {
		t.Fatalf("legacyTaskFile() = %q, want %q", got, want)
	}
}
func TestDispatchOutsideSCMIsErrNotService(t *testing.T) {
	ran := false
	err := Dispatch(func(context.Context) error { ran = true; return nil })
	if !errors.Is(err, ErrNotService) {
		t.Fatalf("Dispatch: %v", err)
	}
	if ran {
		t.Fatal("run called outside the SCM")
	}
}

func TestStatusToWin32(t *testing.T) {
	var cp uint32
	st := toWin32(Status{State: StopPending, WaitHint: StopWaitHint}, &cp)
	if st.currentState != 3 || st.waitHint != 20000 || st.checkPoint != 1 || st.controlsAccepted != 0 || st.serviceType != 0x10 {
		t.Errorf("stop_pending: %+v", st)
	}
	st = toWin32(Status{State: StopPending, WaitHint: StopWaitHint}, &cp)
	if st.checkPoint != 2 {
		t.Errorf("checkpoint not advanced: %+v", st)
	}
	st = toWin32(Status{State: Running}, &cp)
	if st.currentState != 4 || st.controlsAccepted != 1|4 || st.checkPoint != 0 || cp != 0 {
		t.Errorf("running: %+v", st)
	}
	st = toWin32(Status{State: Stopped, Failed: true}, &cp)
	if st.win32ExitCode != 1066 || st.serviceSpecificExitCode != 1 {
		t.Errorf("failed: %+v", st)
	}
	st = toWin32(Status{State: Stopped}, &cp)
	if st.win32ExitCode != 0 || st.serviceSpecificExitCode != 0 {
		t.Errorf("clean stop: %+v", st)
	}
}
