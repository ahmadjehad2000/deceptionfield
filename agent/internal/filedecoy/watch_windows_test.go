package filedecoy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// fixture4663 is a Security 4663 as EvtRender gives it, with the values that
// vary filled in.
func fixture4663(object, objectType, mask, pid, process string) string {
	return `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>` +
		`<Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/>` +
		`<EventID>4663</EventID><Version>1</Version><Level>0</Level><Task>12800</Task><Opcode>0</Opcode>` +
		`<Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='2026-12-18T09:00:00.1234567Z'/>` +
		`<EventRecordID>48213</EventRecordID><Correlation/><Execution ProcessID='4' ThreadID='8120'/>` +
		`<Channel>Security</Channel><Computer>HOST01</Computer><Security/></System><EventData>` +
		`<Data Name='SubjectUserSid'>S-1-5-21-1004336348-1177238915-682003330-1001</Data>` +
		`<Data Name='SubjectUserName'>alice</Data><Data Name='SubjectDomainName'>HOST01</Data>` +
		`<Data Name='SubjectLogonId'>0x3e5c1</Data><Data Name='ObjectServer'>Security</Data>` +
		`<Data Name='ObjectType'>` + objectType + `</Data><Data Name='ObjectName'>` + object + `</Data>` +
		`<Data Name='HandleId'>0x2a4</Data><Data Name='AccessList'>%%4416
				</Data><Data Name='AccessMask'>` + mask + `</Data><Data Name='ProcessId'>` + pid + `</Data>` +
		`<Data Name='ProcessName'>` + process + `</Data><Data Name='ResourceAttributes'>S:AI</Data>` +
		`</EventData></Event>`
}

func TestParseAccessEvent(t *testing.T) {
	ev, err := parseAccessEvent([]byte(fixture4663(`C:\Users\Public\Documents\Payroll.xlsx`, "File", "0x1", "0x1a2c",
		`C:\Windows\System32\notepad.exe`)))
	want := accessEvent{object: `C:\Users\Public\Documents\Payroll.xlsx`, objectType: "File", mask: 1, pid: 0x1a2c,
		process: `C:\Windows\System32\notepad.exe`, user: "alice"}
	if err != nil || ev != want {
		t.Fatalf("%v %+v", err, ev)
	}
	// A volume the log names by device is opened through GLOBALROOT.
	ev, err = parseAccessEvent([]byte(fixture4663(`\Device\HarddiskVolume3\share\a.txt`, "File", "0x3", "0x4", "")))
	if err != nil || ev.mask != 3 || ev.pid != 4 || openable(ev.object) != `\\?\GLOBALROOT\Device\HarddiskVolume3\share\a.txt` {
		t.Fatalf("%v %+v", err, ev)
	}
	if openable(want.object) != want.object {
		t.Fatal("a drive path is opened as is")
	}
	for name, raw := range map[string]string{
		"other event": strings.Replace(fixture4663("x", "File", "0x1", "0x4", ""), "<EventID>4663<", "<EventID>4656<", 1),
		"malformed":   fixture4663("x", "File", "0x1", "0x4", "")[:300],
		"bad pid":     fixture4663("x", "File", "0x1", "pid", ""),
		"oversized":   fixture4663(strings.Repeat("a", maxEventXML), "File", "0x1", "0x4", ""),
	} {
		if _, err := parseAccessEvent([]byte(raw)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

type winOpens struct {
	mu    sync.Mutex
	ids   []string
	paths []string
	act   []wire.Actor
}

func (o *winOpens) opened(id string, actor func() wire.Actor) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.ids = append(o.ids, id)
	o.act = append(o.act, actor())
}

func (o *winOpens) openedPath(path string, actor wire.Actor) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.paths = append(o.paths, path)
	o.act = append(o.act, actor)
}

func pathID(t *testing.T, path string) string {
	t.Helper()
	id, err := fileIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestOwnPidAndNonReadsAreDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.txt")
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	o := &winOpens{}
	w := newAuditWatcher(o.opened, o.openedPath, func(string) bool { return true })
	self := os.Getpid()
	read := func(pid int) accessEvent {
		return accessEvent{object: path, objectType: "File", mask: fileReadData, pid: pid,
			process: `C:\Windows\System32\cmd.exe`, user: "alice"}
	}
	w.dispatch(read(self))
	write := read(1)
	write.mask = 0x2 // audited by an entry someone else set
	w.dispatch(write)
	key := read(1)
	key.objectType = "Key"
	w.dispatch(key)
	if len(o.ids)+len(o.paths) != 0 {
		t.Fatalf("own read, write or registry access reported: %v %v", o.ids, o.paths)
	}
	w.dispatch(read(1))
	if len(o.ids) != 1 || o.ids[0] != pathID(t, path) ||
		o.act[0] != (wire.Actor{User: "alice", Process: "cmd.exe", Pid: 1}) {
		t.Fatalf("%v %+v", o.ids, o.act)
	}
	// A file gone by the time the event is read is matched by its path.
	gone := read(1)
	gone.object = filepath.Join(filepath.Dir(path), "gone.txt")
	w.dispatch(gone)
	if len(o.paths) != 1 || o.paths[0] != gone.object {
		t.Fatalf("%v", o.paths)
	}
}

// acl builds an ACL of the given ACEs.
func acl(aces ...[]byte) []byte {
	body := bytes.Join(aces, nil)
	size := 8 + len(body)
	return append([]byte{2, 0, byte(size), byte(size >> 8), byte(len(aces)), 0, 0, 0}, body...)
}

func TestReadAuditEntryIsAddedOnce(t *testing.T) {
	ours := readAuditACE()
	got, err := withReadAudit(nil)
	if err != nil || !bytes.Equal(got, acl(ours)) {
		t.Fatalf("%v %x", err, got)
	}
	// Someone's entry (failed writes by Everyone) is kept, after ours.
	theirs := append([]byte{systemAuditACEType, 0x80, 20, 0, 2, 0, 0, 0}, everyoneSID...)
	got, err = withReadAudit(acl(theirs))
	if err != nil || !bytes.Equal(got, acl(ours, theirs)) {
		t.Fatalf("%v %x", err, got)
	}
	if got, err := withReadAudit(got); err != nil || got != nil {
		t.Fatalf("already audited, changed again: %v %x", err, got)
	}
	// An inherit-only entry audits children, not the file: ours is added.
	inherit := slicesClone(ours)
	inherit[1] |= inheritOnlyACEFlag
	if got, err := withReadAudit(acl(inherit)); err != nil || got == nil {
		t.Fatalf("%v %x", err, got)
	}
	for name, bad := range map[string][]byte{
		"short":    {2, 0, 8},
		"size":     {2, 0, 200, 0, 0, 0, 0, 0},
		"ace size": acl([]byte{systemAuditACEType, 0, 2, 0}),
	} {
		if _, err := withReadAudit(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func slicesClone(b []byte) []byte { return append([]byte(nil), b...) }

var procEvtQuery = modWevtapi.NewProc("EvtQuery")

// The subscription's query is checked by the event log on a channel any user
// can read.
func TestAuditQueryIsValid(t *testing.T) {
	ch, _ := syscall.UTF16PtrFromString("Application")
	q, _ := syscall.UTF16PtrFromString(auditQuery())
	const queryChannelPath, forward = 0x1, 0x100
	h, _, err := procEvtQuery.Call(0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), queryChannelPath|forward)
	if h == 0 {
		t.Fatalf("%s: %v", auditQuery(), err)
	}
	evtClose(h)
}

func elevated(t *testing.T) bool {
	t.Helper()
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	var e, n uint32
	const tokenElevation = 20
	if err := syscall.GetTokenInformation(tok, tokenElevation, (*byte)(unsafe.Pointer(&e)), 4, &n); err != nil {
		t.Fatal(err)
	}
	return e != 0
}

func TestUnelevatedWatcherIsUnavailable(t *testing.T) {
	if elevated(t) {
		t.Skip("runs elevated")
	}
	r := newRig(t)
	w := NewWatcher(r.m)
	t.Cleanup(w.Close)
	if st := w.Watch(map[string]string{}); st.State != "off" {
		t.Fatalf("no decoys, still started: %+v", st)
	}
	r.place(t, placement("p1", "a.txt", "documents"))
	for range 2 {
		if st := w.Watch(r.m.Paths()); st != (wire.WatchState{State: "unavailable", Reason: reasonNeedsAdmin}) {
			t.Fatalf("%+v", st)
		}
	}
	w.Close()
	if st := w.Watch(map[string]string{}); st.State != "off" {
		t.Fatalf("%+v", st)
	}
}

func TestAuditReportsOpen(t *testing.T) {
	if !elevated(t) {
		if os.Getenv("DF_REQUIRE_PRIVILEGED") == "1" {
			t.Fatal("DF_REQUIRE_PRIVILEGED=1, but auditing needs Administrator")
		}
		t.Skip("auditing needs Administrator")
	}
	r := newRig(t)
	r.place(t, placement("p1", "a.txt", "shared"))
	path := r.m.Paths()["p1"]
	w := NewWatcher(r.m)
	t.Cleanup(w.Close)
	if st := w.Watch(r.m.Paths()); st.State != "watching" {
		t.Fatalf("%+v", st)
	}
	// The agent's own reads, as the drift check makes them, are not opens;
	// nor is another file in the folder.
	r.m.Check()
	other := filepath.Join(filepath.Dir(path), "other.txt")
	os.WriteFile(other, []byte("x"), 0o644)
	if err := exec.Command("cmd", "/c", "type", other).Run(); err != nil {
		t.Fatal(err)
	}
	// Named in another case: matched by identity, not by the logged name.
	cmd := exec.Command("cmd", "/c", "type", strings.ToUpper(path))
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	// A scanner may read the decoy too: only the child's read is required.
	ev := r.waitReadBy(t, cmd.Process.Pid)
	if a := ev.Actor; !strings.EqualFold(a.Process, "cmd.exe") || a.User == "" {
		t.Fatalf("%+v", a)
	}

	// A restored decoy is a new file: it carries the audit entry from its
	// first moment, with no new Watch.
	os.Remove(path)
	r.advance(61 * time.Second)
	r.m.Check() // delete event, restore
	cmd = exec.Command("cmd", "/c", "type", path)
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	r.waitReadBy(t, cmd.Process.Pid)
	deletes := 0
	for _, ev := range r.events() {
		if ev.Action == "delete" {
			deletes++
		}
	}
	if deletes != 1 {
		t.Fatalf("%+v", r.events())
	}
}

// waitReadBy waits up to the event log's delivery time for a read by pid,
// and fails on any read reported for the agent itself. A failure lists what
// the Security log itself holds, which tells a read that was never audited
// from one that was audited and not delivered.
func (r *rig) waitReadBy(t *testing.T, pid int) wire.Event {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		for _, ev := range r.events() {
			if ev.Action == "read" && ev.Actor != nil && ev.Actor.Pid == os.Getpid() {
				t.Fatalf("the agent's own read reported: %+v", ev)
			}
			if ev.Action == "read" && ev.Actor != nil && ev.Actor.Pid == pid {
				return ev
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no read by %d (0x%x): %+v\nthe Security log's 4663s of the last minute:\n%s", pid, pid, r.events(), recent4663s())
	return wire.Event{}
}

// fakeSys is an auditSys that needs no privilege: its subscriptions are real
// events nothing signals, every decoy is audited, and the test read comes
// back at once unless deaf.
type fakeSys struct {
	w          *auditWatcher
	deaf       bool // the log delivers nothing
	probes     int
	mu         sync.Mutex
	policy     bool // success auditing on
	canEnable  bool
	enables    int
	queries    int
	subscribes int
}

func (f *fakeSys) sys() auditSys {
	return auditSys{
		privilege: func() error { return nil },
		policyOn: func() (bool, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.queries++
			return f.policy, nil
		},
		enablePolicy: func() error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.enables++
			if !f.canEnable {
				return errors.New("refused")
			}
			f.policy = true
			return nil
		},
		subscribe: func(string) (*subscription, error) {
			f.mu.Lock()
			f.subscribes++
			f.mu.Unlock()
			return newSubscription()
		},
		audit: func(string, func(string) bool) error { return nil },
		// Called by Watch, which holds the watcher's lock.
		probe: func(string) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.probes++
			if !f.deaf {
				f.w.sub.prove()
			}
			return nil
		},
	}
}

func (f *fakeSys) set(policy, canEnable bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.policy, f.canEnable = policy, canEnable
}

func fakeWatcher(t *testing.T) (*auditWatcher, *fakeSys) {
	t.Helper()
	f := &fakeSys{policy: true, canEnable: true}
	w := newAuditWatcher(func(string, func() wire.Actor) {}, func(string, wire.Actor) {}, func(string) bool { return true })
	f.w = w
	w.sys = f.sys()
	t.Cleanup(w.Close)
	return w, f
}

var decoys = map[string]string{"p1": `C:\x\a.txt`}

func TestPolicyDisabledMidWatchIsRetriedEverySync(t *testing.T) {
	w, f := fakeWatcher(t)
	if st := w.Watch(decoys); st.State != "watching" {
		t.Fatalf("%+v", st)
	}
	// Someone turned it off: turned back on at the next sync.
	f.set(false, true)
	if st := w.Watch(decoys); st.State != "watching" || f.enables != 1 {
		t.Fatalf("%+v, %d enables", st, f.enables)
	}
	// Off and cannot be turned on: unavailable, and the stream is stopped.
	f.set(false, false)
	want := wire.WatchState{State: "unavailable", Reason: reasonPolicyOff}
	if st := w.Watch(decoys); st != want || w.sub != nil || w.auditing.Load() {
		t.Fatalf("%+v", st)
	}
	// Retried at every sync though the decoys are unchanged.
	if st := w.Watch(decoys); st.State != "unavailable" || f.enables != 3 {
		t.Fatalf("%+v, %d enables", st, f.enables)
	}
	f.set(true, false)
	if st := w.Watch(decoys); st.State != "watching" || f.subscribes != 2 {
		t.Fatalf("%+v, %d subscribes", st, f.subscribes)
	}
}

func TestEmptySetStopsWithoutTouchingPolicy(t *testing.T) {
	w, f := fakeWatcher(t)
	if st := w.Watch(map[string]string{}); st.State != "off" || f.queries != 0 {
		t.Fatalf("%+v, %d queries", st, f.queries)
	}
	w.Watch(decoys)
	q := f.queries
	if st := w.Watch(map[string]string{}); st.State != "off" || w.sub != nil || f.queries != q {
		t.Fatalf("%+v, %d queries", st, f.queries-q)
	}
}

func TestLostSubscriptionIsRetriedNextSync(t *testing.T) {
	w, f := fakeWatcher(t)
	w.Watch(decoys)
	w.lost(w.sub, errors.New("gone"))
	if st := w.report(); st != (wire.WatchState{State: "unavailable", Reason: reasonLogLost}) {
		t.Fatalf("%+v", st)
	}
	if st := w.Watch(decoys); st.State != "watching" || f.subscribes != 2 {
		t.Fatalf("%+v, %d subscribes", st, f.subscribes)
	}
	// A refusal that no sync can change waits for the decoys to change.
	f.mu.Lock()
	f.subscribes = 0
	f.mu.Unlock()
	w.sys.subscribe = func(string) (*subscription, error) { f.subscribes++; return nil, errors.New("no") }
	w.lost(w.sub, errors.New("gone"))
	for range 3 {
		w.Watch(decoys)
	}
	if f.subscribes != 1 || w.report().Reason != reasonSubscribe {
		t.Fatalf("%d subscribes, %+v", f.subscribes, w.report())
	}
}

func (w *auditWatcher) report() wire.WatchState {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.st.report()
}

func testScanners(t *testing.T) scannerSet {
	t.Helper()
	t.Setenv("ProgramFiles", `C:\Program Files`)
	t.Setenv("ProgramW6432", `C:\Program Files`)
	t.Setenv("ProgramData", `C:\ProgramData`)
	t.Setenv("SystemRoot", `C:\WINDOWS`)
	return newScannerSet()
}

func TestScannerReadsAreDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.txt")
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	o := &winOpens{}
	w := newAuditWatcher(o.opened, o.openedPath, func(string) bool { return true })
	w.scanners = testScanners(t)
	read := func(image string) accessEvent {
		return accessEvent{object: path, objectType: "File", mask: fileReadData, pid: 7, process: image}
	}
	dropped := []string{
		`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe`,
		`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MpDefenderCoreService.exe`,
		`c:\programdata\microsoft\windows defender\platform\4.18.1-0\nissrv.exe`,
		`C:\Program Files\Windows Defender\MsMpEng.exe`,
		`C:\Program Files\Windows Defender\NisSrv.exe`,
		`C:\Program Files\Windows Defender\MpDefenderCoreService.exe`,
		`c:\windows\system32\SEARCHPROTOCOLHOST.EXE`,
		`C:\Windows\System32\SearchIndexer.exe`,
		`C:\Windows\System32\SearchFilterHost.exe`,
		`C:\Windows\SysWOW64\SearchProtocolHost.exe`,
		`C:\Windows\SysWOW64\SearchFilterHost.exe`,
	}
	for _, image := range dropped {
		w.dispatch(read(image))
	}
	if len(o.ids) != 0 || w.scans.dropped() != len(dropped) {
		t.Fatalf("%v, %d dropped", o.ids, w.scans.dropped())
	}
	// Same names anywhere else, including user-writable folders under
	// System32 and SysWOW64, or reached by .., are reported.
	reported := []string{
		`C:\Users\Public\MsMpEng.exe`,
		`C:\Windows\..\Users\x\SearchIndexer.exe`,
		`C:\ProgramData\MsMpEng.exe`,
		`MsMpEng.exe`,
		`C:\Program Files Evil\MsMpEng.exe`,
		`C:\Program Files Evil\Windows Defender\MsMpEng.exe`,
		`C:\Program Files\MsMpEng.exe`,
		`C:\Windows\Temp\SearchIndexer.exe`,
		`C:\Windows\System32\spool\drivers\color\SearchIndexer.exe`,
		`C:\Windows\System32\Tasks\SearchProtocolHost.exe`,
		`C:\Windows\SysWOW64\Tasks\SearchFilterHost.exe`,
		`C:\Windows\SysWOW64\SearchIndexer.exe`,
		`C:\Windows\System32\MsMpEng.exe`,
		`C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe`,
		`C:\ProgramData\Microsoft\Windows Defender\Platform\a\b\MsMpEng.exe`,
		`C:\ProgramData\Microsoft\Windows Defender\Platform\..\MsMpEng.exe`,
		`C:\ProgramData\Microsoft\Windows Defender\Platform\a/b\MsMpEng.exe`,
		`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\SearchIndexer.exe`,
	}
	for _, image := range reported {
		w.dispatch(read(image))
	}
	if len(o.ids) != len(reported) || w.scans.dropped() != len(dropped) {
		t.Fatalf("%v, %d dropped", o.ids, w.scans.dropped())
	}
}

func TestScannerSetIsExactImages(t *testing.T) {
	s := testScanners(t)
	var exact []string
	for p := range s.exact {
		exact = append(exact, p)
	}
	sort.Strings(exact)
	want := `c:\program files\windows defender\mpdefendercoreservice.exe|c:\program files\windows defender\msmpeng.exe|c:\program files\windows defender\nissrv.exe|` +
		`c:\windows\system32\searchfilterhost.exe|c:\windows\system32\searchindexer.exe|c:\windows\system32\searchprotocolhost.exe|` +
		`c:\windows\syswow64\searchfilterhost.exe|c:\windows\syswow64\searchprotocolhost.exe`
	if got := strings.Join(exact, "|"); got != want {
		t.Fatal(got)
	}
	if got := strings.Join(s.platforms, "|"); got != `c:\programdata\microsoft\windows defender\platform\` {
		t.Fatal(got)
	}
	t.Setenv("ProgramFiles", "")
	t.Setenv("ProgramW6432", "")
	t.Setenv("ProgramData", "relative")
	t.Setenv("SystemRoot", "")
	if s := newScannerSet(); len(s.exact) != 0 || len(s.platforms) != 0 {
		t.Fatalf("%+v", s)
	}
}

// captured4663 is a 4663 as the Security log of Windows 11 24H2 (build
// 26100) rendered it for `cmd /c type` of an audited file reached through a
// short (8.3) folder name; only the account, the host and the SID are
// changed.
const captured4663 = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>4663</EventID><Version>1</Version><Level>0</Level><Task>12800</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='2026-12-19T15:38:43.5860068Z'/><EventRecordID>1357937</EventRecordID><Correlation/><Execution ProcessID='4' ThreadID='24292'/><Channel>Security</Channel><Computer>HOST01</Computer><Security/></System><EventData><Data Name='SubjectUserSid'>S-1-5-21-1004336348-1177238915-682003330-1001</Data><Data Name='SubjectUserName'>alice</Data><Data Name='SubjectDomainName'>HOST01</Data><Data Name='SubjectLogonId'>0xd2c70</Data><Data Name='ObjectServer'>Security</Data><Data Name='ObjectType'>File</Data><Data Name='ObjectName'>C:\Users\ALICE~1.HOS\AppData\Local\Temp\TestAuditReportsOpen264641340\002\decoys\a.txt</Data><Data Name='HandleId'>0xbc</Data><Data Name='AccessList'>%%4416
				</Data><Data Name='AccessMask'>0x1</Data><Data Name='ProcessId'>0x5fdc</Data><Data Name='ProcessName'>C:\Windows\System32\cmd.exe</Data><Data Name='ResourceAttributes'>S:AI</Data></EventData></Event>`

func TestParseCapturedEvent(t *testing.T) {
	ev, err := parseAccessEvent([]byte(captured4663))
	want := accessEvent{object: `C:\Users\ALICE~1.HOS\AppData\Local\Temp\TestAuditReportsOpen264641340\002\decoys\a.txt`,
		objectType: "File", mask: fileReadData, pid: 24540, process: `C:\Windows\System32\cmd.exe`, user: "alice"}
	if err != nil || ev != want {
		t.Fatalf("%v %+v", err, ev)
	}
}

var (
	procRegisterES   = modAdvapi32.NewProc("RegisterEventSourceW")
	procReportEvent  = modAdvapi32.NewProc("ReportEventW")
	procDeregisterES = modAdvapi32.NewProc("DeregisterEventSource")
)

// A pull subscription delivers an event written after it was made, though
// nothing signalled it first: the event log raises the signal only after a
// read came back empty, and a reader that waits before its first read gets
// nothing, for ever. Shown on the Application log, which any user can read
// and write.
func TestPumpDeliversWithoutAFirstSignal(t *testing.T) {
	source := fmt.Sprintf("DeceptionfieldTest%d", os.Getpid())
	s, err := subscribe("Application", fmt.Sprintf("*[System[Provider[@Name='%s']]]", source))
	if err != nil {
		t.Fatal(err)
	}
	got, done := make(chan string, 4), make(chan error, 1)
	go func() {
		err := s.pump(func(raw []byte) { got <- string(raw) })
		s.close()
		done <- err
	}()
	time.Sleep(500 * time.Millisecond) // the reader is waiting by now
	name, _ := syscall.UTF16PtrFromString(source)
	h, _, err := procRegisterES.Call(0, uintptr(unsafe.Pointer(name)))
	if h == 0 {
		t.Fatalf("RegisterEventSource: %v", err)
	}
	defer procDeregisterES.Call(h)
	marker, _ := syscall.UTF16PtrFromString("pull subscription test")
	const information = 4
	if r, _, err := procReportEvent.Call(h, information, 0, 1, 0, 1, 0, uintptr(unsafe.Pointer(&marker)), 0); r == 0 {
		t.Fatalf("ReportEvent: %v", err)
	}
	select {
	case raw := <-got:
		if !strings.Contains(raw, "pull subscription test") {
			t.Fatalf("another event: %s", raw)
		}
	case err := <-done:
		t.Fatalf("the reader stopped: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the event was not delivered")
	}
	procSetEv.Call(uintptr(s.stop))
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A watcher whose test read never comes back from the log is never watching:
// it waits in starting, then is unavailable and retried at every sync, and
// watches as soon as a read is delivered.
func TestUndeliveredTestReadIsNotWatching(t *testing.T) {
	oldWait, oldTimeout := proofWait, proofTimeout
	proofWait, proofTimeout = 20*time.Millisecond, time.Hour
	t.Cleanup(func() { proofWait, proofTimeout = oldWait, oldTimeout })
	w, f := fakeWatcher(t)
	f.deaf = true
	for range 2 {
		if st := w.Watch(decoys); st != (wire.WatchState{State: "starting", Reason: reasonProving}) || w.sub == nil {
			t.Fatalf("%+v", st)
		}
	}
	proofTimeout = 0
	want := wire.WatchState{State: "unavailable", Reason: reasonNoDelivery}
	if st := w.Watch(decoys); st != want || w.sub != nil || w.auditing.Load() {
		t.Fatalf("%+v", st)
	}
	// Retried with a new subscription and a new test read, and still not
	// starting over while nothing is delivered.
	proofTimeout = time.Hour
	if st := w.Watch(decoys); st != want || f.subscribes != 2 || f.probes != 4 {
		t.Fatalf("%+v, %d subscribes, %d probes", st, f.subscribes, f.probes)
	}
	f.mu.Lock()
	f.deaf = false
	f.mu.Unlock()
	if st := w.Watch(decoys); st.State != "watching" {
		t.Fatalf("%+v", st)
	}
	// Proven once: no further test read.
	if st := w.Watch(decoys); st.State != "watching" || f.probes != 5 {
		t.Fatalf("%+v, %d probes", st, f.probes)
	}
}

// recent4663s lists the 4663s the Security log holds from the last minute,
// read by a query and not by the watcher's subscription.
func recent4663s() string {
	ch, _ := syscall.UTF16PtrFromString("Security")
	q, _ := syscall.UTF16PtrFromString("*[System[(EventID=4663) and TimeCreated[timediff(@SystemTime) <= 60000]]]")
	const queryChannelPath, forward = 0x1, 0x100
	h, _, err := procEvtQuery.Call(0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), queryChannelPath|forward)
	if h == 0 {
		return fmt.Sprintf("  (query failed: %v)", err)
	}
	defer evtClose(h)
	var out strings.Builder
	batch := make([]uintptr, eventBatch)
	buf := make([]uint16, maxEventXML/2)
	for {
		var n uint32
		if ok, _, _ := procEvtNext.Call(h, eventBatch, uintptr(unsafe.Pointer(&batch[0])), 1000, 0,
			uintptr(unsafe.Pointer(&n))); ok == 0 {
			break
		}
		for _, e := range batch[:n] {
			raw, err := render(e, buf)
			evtClose(e)
			if err != nil {
				continue
			}
			if ev, err := parseAccessEvent(raw); err != nil {
				fmt.Fprintf(&out, "  (unparsed: %s)\n", raw)
			} else {
				fmt.Fprintf(&out, "  pid %d %s mask 0x%x %s %s\n", ev.pid, ev.process, ev.mask, ev.objectType, ev.object)
			}
		}
	}
	if out.Len() == 0 {
		return "  (none: the read was not audited)"
	}
	return out.String()
}
