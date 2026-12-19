//go:build windows

package filedecoy

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

var (
	modAdvapi32  = syscall.NewLazyDLL("advapi32.dll")
	modWevtapi   = syscall.NewLazyDLL("wevtapi.dll")
	modKernel32  = syscall.NewLazyDLL("kernel32.dll")
	procLookupPV = modAdvapi32.NewProc("LookupPrivilegeValueW")
	procAdjustTP = modAdvapi32.NewProc("AdjustTokenPrivileges")
	procAuditQSP = modAdvapi32.NewProc("AuditQuerySystemPolicy")
	procAuditSSP = modAdvapi32.NewProc("AuditSetSystemPolicy")
	procAuditFre = modAdvapi32.NewProc("AuditFree")
	procGetSI    = modAdvapi32.NewProc("GetSecurityInfo")
	procSetSI    = modAdvapi32.NewProc("SetSecurityInfo")
	procEvtSub   = modWevtapi.NewProc("EvtSubscribe")
	procEvtNext  = modWevtapi.NewProc("EvtNext")
	procEvtRend  = modWevtapi.NewProc("EvtRender")
	procEvtClose = modWevtapi.NewProc("EvtClose")
	procCreateEv = modKernel32.NewProc("CreateEventW")
	procSetEv    = modKernel32.NewProc("SetEvent")
	procResetEv  = modKernel32.NewProc("ResetEvent")
	procWaitMany = modKernel32.NewProc("WaitForMultipleObjects")
	procLocalFre = modKernel32.NewProc("LocalFree")
)

const (
	accessSystemSecurity = 0x01000000
	readControl          = 0x00020000
	fileReadAttributes   = 0x80
	fileReadData         = 0x1
	seFileObject         = 1
	saclSecurityInfo     = 0x8
	sePrivilegeEnabled   = 0x2
	tokenAdjustPrivs     = 0x20
	tokenQuery           = 0x8
	auditSuccess         = 0x1
	auditFailure         = 0x2
	evtSubscribeFuture   = 1
	evtRenderEventXML    = 1
	waitObject0          = 0
	waitInfinite         = 0xFFFFFFFF
	errNotAllAssigned    = syscall.Errno(1300)
	errNoMoreItems       = syscall.Errno(259)
	errTimeout           = syscall.Errno(1460)
	errInsufficientBuf   = syscall.Errno(122)

	systemAuditACEType   = 2
	successfulAccessFlag = 0x40
	inheritOnlyACEFlag   = 0x08

	event4663   = 4663
	taskFileSys = 12800 // the File System subcategory's task in 4663

	// maxEventXML bounds one rendered event; a larger one is skipped.
	maxEventXML = 64 << 10
	eventBatch  = 16
)

const (
	reasonNeedsAdmin  = "needs SYSTEM or Administrator"
	reasonAuditPolicy = "audit policy"
	reasonPolicyOff   = "audit policy disabled"
	reasonSubscribe   = "the Security log could not be read"
	reasonLogLost     = "the Security log subscription failed"
	reasonAuditDecoy  = "could not set a decoy's audit entry"
	reasonNoDecoy     = "no decoy could be audited"
	reasonProving     = "waiting for the Security log to report the agent's test read"
	reasonNoDelivery  = "the Security log did not report the agent's test read"
)

// proofWait is how long one Watch waits for the test read to
// come back, and proofTimeout how long a subscription may stay unproven
// before the watcher is unavailable.
var (
	proofWait    = 3 * time.Second
	proofTimeout = 30 * time.Second
)

// guid is a Windows GUID.
type guid struct {
	data1        uint32
	data2, data3 uint16
	data4        [8]byte
}

var (
	// fileSystemSubcategory is {0CCE921D-69AE-11D9-BED3-505054503030}, in
	// the Object Access category {6997984A-797A-11D9-BED3-505054503030}.
	fileSystemSubcategory = guid{0x0CCE921D, 0x69AE, 0x11D9, [8]byte{0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}}
	objectAccessCategory  = guid{0x6997984A, 0x797A, 0x11D9, [8]byte{0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}}

	// everyoneSID is S-1-1-0.
	everyoneSID = []byte{1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}
)

// NewWatcher returns the audit watcher for m. Every decoy m writes gets the
// audit entry before it takes its path.
func NewWatcher(m *Manager) Watcher {
	w := newAuditWatcher(m.OpenedFile, m.Opened, m.isDecoy)
	m.setPrepare(w.prepare)
	return w
}

// auditWatcher reports opens of the decoys from the Security log. It turns on
// success auditing of the "File System" subcategory and adds one audit entry
// (Everyone, FILE_READ_DATA, success) to each decoy file's own SACL, keeping
// the entries already there; it changes no other file and no other policy.
// Each 4663 the subscription delivers is matched by the opened file's
// identity (volume serial and file index), so a decoy reached through a
// junction, a short name or another case is still recognised.
//
// The entry is set on the decoy, not inherited from its folder: an
// inheritable entry on the folder would change the SACL of every file in it.
// Every write makes a new file (temp file renamed over the decoy), so the
// entry is set on the temp file before the rename through the manager's
// prepare hook, and a restored decoy is audited from its first moment. Watch
// sets it again on every decoy, which heals an entry someone removed.
//
// Neither the audit policy nor the entries are undone on Close: the policy
// is a host setting others may rely on, and the entries audit only the
// agent's own decoys.
//
// SeSecurityPrivilege is enabled once, at start, and stays enabled. It is
// process-wide: enabling and disabling it around each call would race
// between Watch and the prepare hook (which runs under the manager's lock on
// another goroutine), so a disable could fail an in-flight SACL write. Only
// this watcher asks for ACCESS_SYSTEM_SECURITY, the one access it grants.
//
// The Security log carries the reads of real-time scanners and the search
// indexer, which read every new file, decoys included. Those whose image is
// one of the exact scanner image paths (scannerSet) are dropped and counted;
// the count is logged at most once a minute. A same-named binary anywhere
// else is reported.
//
// Watching is reported only once the whole path is proven: after arming, the
// agent reads one byte of a decoy itself and waits for the log to deliver
// that read's 4663 (which dispatch then drops as its own). A policy another
// setting overrides, an audit entry that does not take or a subscription
// that delivers nothing therefore shows as starting, then unavailable, and
// never as watching.
type auditWatcher struct {
	opened     func(id string, actor func() wire.Actor)
	openedPath func(path string, actor wire.Actor)
	isDecoy    func(id string) bool
	self       int // the agent's pid: its own drift-check reads are not opens
	sys        auditSys

	// scanners are the images whose reads are dropped; resolved once.
	scanners scannerSet
	scans    scanCount

	// auditing is whether new decoys get the audit entry: true from a
	// successful start until the subscription stops. It is read by prepare,
	// under the manager's lock, so it is not guarded by mu.
	auditing atomic.Bool
	readers  sync.WaitGroup // the read goroutines not yet returned

	mu  sync.Mutex
	st  watchMachine
	sub *subscription // nil while off or unavailable
	// tried is the decoy set (by path key) the last Watch armed or failed
	// with. While unavailable for a reason that is not retried every sync,
	// an unchanged set is not tried again.
	tried map[string]string
	// deaf is set when a subscription ran out of proofTimeout unproven and
	// cleared by the next proof: while set, a retry that is not proven
	// within one proofWait stays unavailable instead of starting over.
	deaf bool
}

// auditSys is the operating system as the watcher uses it; tests replace it.
type auditSys struct {
	privilege    func() error
	policyOn     func() (bool, error) // success auditing of File System is on
	enablePolicy func() error
	subscribe    func(query string) (*subscription, error)
	audit        func(path string, ours func(id string) bool) error
	probe        func(path string) error // the agent's own audited read of a decoy
}

var realAuditSys = auditSys{
	privilege:    enableSecurityPrivilege,
	policyOn:     fileSystemAuditOn,
	enablePolicy: enableFileSystemAudit,
	subscribe:    func(query string) (*subscription, error) { return subscribe("Security", query) },
	audit:        addReadAudit,
	probe:        readOneByte,
}

func newAuditWatcher(opened func(string, func() wire.Actor), openedPath func(string, wire.Actor),
	isDecoy func(string) bool) *auditWatcher {
	return &auditWatcher{opened: opened, openedPath: openedPath, isDecoy: isDecoy, self: os.Getpid(),
		sys: realAuditSys, scanners: newScannerSet(), st: watchMachine{status: watchOff}}
}

// retriedEverySync is whether unavailable for reason is tried again at every
// Watch, set changed or not: the policy can be turned back on and the log
// can come back, without any decoy changing. One try per sync bounds it.
func retriedEverySync(reason string) bool {
	return reason == reasonAuditPolicy || reason == reasonPolicyOff || reason == reasonLogLost ||
		reason == reasonNoDelivery
}

// Watch sets the audit entry on the decoys at paths. It starts auditing on
// the first call that has paths and checks the audit policy on every call
// that has; an empty set stops it (off) without touching the policy. After
// unavailable it tries again when the decoys changed, or at once for a
// reason retried every sync. It reports watching only while a decoy is
// audited.
func (w *auditWatcher) Watch(paths map[string]string) wire.WatchState {
	want := map[string]string{}
	for _, p := range paths {
		want[pathKey(p)] = p
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(want) == 0 {
		if w.st.status != watchOff {
			w.stop()
			w.tried = nil
			w.st.step(watchStop, "")
		}
		return w.st.report()
	}
	if w.st.status == watchUnavailable && !retriedEverySync(w.st.reason) && maps.Equal(want, w.tried) {
		return w.st.report()
	}
	w.tried = want
	if w.sub == nil {
		if w.st.status != watchStarting && w.st.status != watchWatching {
			w.st.step(watchStart, "")
		}
		if reason := w.start(); reason != "" {
			w.st.step(watchRefused, reason)
			return w.st.report()
		}
	} else if err := w.ensurePolicy(); err != nil {
		log.Printf("filedecoy: File System audit policy: %v", err)
		w.stop()
		w.st.step(watchRefused, reasonPolicyOff)
		return w.st.report()
	}
	armed, reason := w.arm(want)
	if reason != "" {
		w.stop()
		w.st.step(watchRefused, reason)
		return w.st.report()
	}
	if len(armed) == 0 {
		w.st.step(watchDisarmed, reasonNoDecoy)
		return w.st.report()
	}
	switch reason := w.prove(armed); reason {
	case "":
		w.st.step(watchArmed, "")
	case reasonProving:
		w.st.step(watchDisarmed, reason)
	default:
		w.stop()
		w.st.step(watchRefused, reason)
	}
	return w.st.report()
}

// prove returns "" once the subscription has delivered a read by the agent
// itself. Until then it reads a byte of one armed decoy, waits proofWait for
// that read to come back, and returns reasonProving, or reasonNoDelivery
// when the subscription has gone proofTimeout without (at once, for a retry
// after that). Opens are reported all the while; only the state waits.
func (w *auditWatcher) prove(armed []string) string {
	s := w.sub
	if s.proven() {
		w.deaf = false
		return ""
	}
	if s.probed.IsZero() {
		s.probed = time.Now()
	}
	var err error
	for _, path := range armed {
		if err = w.sys.probe(path); err == nil {
			break
		}
	}
	if err != nil {
		log.Printf("filedecoy: test read of a decoy: %v", err)
	}
	t := time.NewTimer(proofWait)
	defer t.Stop()
	select {
	case <-s.proof:
		w.deaf = false
		return ""
	case <-t.C:
	}
	if !w.deaf && time.Since(s.probed) < proofTimeout {
		return reasonProving
	}
	w.deaf = true
	return reasonNoDelivery
}

// Close stops the subscription and waits for its reader, so no open is
// reported after it returns.
func (w *auditWatcher) Close() {
	w.mu.Lock()
	w.stop()
	w.tried = nil
	w.st.step(watchStop, "")
	w.mu.Unlock()
	w.readers.Wait()
}

// ensurePolicy turns success auditing of File System back on if it is off.
func (w *auditWatcher) ensurePolicy() error {
	on, err := w.sys.policyOn()
	if err != nil || on {
		return err
	}
	return w.sys.enablePolicy()
}

// start enables the privilege and the audit policy and subscribes, or
// returns why it cannot.
func (w *auditWatcher) start() string {
	if err := w.sys.privilege(); err != nil {
		if !errors.Is(err, errNotAllAssigned) {
			log.Printf("filedecoy: SeSecurityPrivilege: %v", err)
		}
		return reasonNeedsAdmin
	}
	if err := w.ensurePolicy(); err != nil {
		log.Printf("filedecoy: File System audit policy: %v", err)
		return reasonAuditPolicy
	}
	s, err := w.sys.subscribe(auditQuery())
	if err != nil {
		log.Printf("filedecoy: Security log: %v", err)
		if errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
			return reasonNeedsAdmin
		}
		return reasonSubscribe
	}
	w.sub = s
	w.auditing.Store(true)
	w.readers.Add(1)
	go w.read(s)
	return ""
}

// stop ends the subscription; its reader closes it on the way out.
func (w *auditWatcher) stop() {
	w.auditing.Store(false)
	if w.sub != nil {
		procSetEv.Call(uintptr(w.sub.stop))
		w.sub = nil
	}
}

// arm sets the audit entry on each decoy and returns the paths audited, or
// why one could not be. A decoy gone or replaced since it was listed is left
// for the next Watch.
func (w *auditWatcher) arm(want map[string]string) ([]string, string) {
	var armed []string
	for _, path := range want {
		switch err := w.sys.audit(path, w.isDecoy); {
		case err == nil:
			armed = append(armed, path)
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, errNotRegular), errors.Is(err, errNotDecoy):
		default:
			log.Printf("filedecoy: audit entry: %v", err)
			return nil, reasonAuditDecoy
		}
	}
	return armed, ""
}

// prepare is the manager's hook: a new decoy file gets the audit entry
// before it is renamed into place. It runs under the manager's lock and does
// not take mu.
func (w *auditWatcher) prepare(tmpPath, id string) {
	if !w.auditing.Load() {
		return
	}
	if err := w.sys.audit(tmpPath, func(got string) bool { return got == id }); err != nil {
		log.Printf("filedecoy: audit entry on a new decoy (set again at the next sync): %v", err)
	}
}

// subscription is a pull subscription to an event log: signal is set when
// events are waiting, stop when the reader must return. proof is closed when
// the log has delivered a read by the agent itself; probed, which Watch
// keeps under the watcher's lock, is when the first test read was made.
type subscription struct {
	h            uintptr // 0 in tests: a log that never has an event
	signal, stop syscall.Handle
	proof        chan struct{}
	proveOnce    sync.Once
	probed       time.Time
}

func newSubscription() (*subscription, error) {
	s := &subscription{proof: make(chan struct{})}
	var err error
	if s.signal, err = createEvent(); err != nil {
		return nil, err
	}
	if s.stop, err = createEvent(); err != nil {
		syscall.CloseHandle(s.signal)
		return nil, err
	}
	return s, nil
}

func (s *subscription) prove() { s.proveOnce.Do(func() { close(s.proof) }) }

func (s *subscription) proven() bool {
	select {
	case <-s.proof:
		return true
	default:
		return false
	}
}

func (s *subscription) close() {
	if s.h != 0 {
		evtClose(s.h)
	}
	syscall.CloseHandle(s.signal)
	syscall.CloseHandle(s.stop)
}

// auditQuery selects the File System 4663s at the event log. Only files with
// an audit entry produce them, the decoys and any file someone else chose to
// audit, so a busy host does not flood the agent. The object name is not
// filtered here: the log names a file as it was opened (a junction, a short
// name, another case), which only the identity match sees through. The
// agent's own reads are dropped by pid in dispatch: ProcessId is a typed
// value, and a string compare on it could silently match nothing.
func auditQuery() string {
	return fmt.Sprintf("*[System[(EventID=%d) and (Task=%d)]]", event4663, taskFileSys)
}

// subscribe is a pull subscription to the future events of channel that
// match query.
func subscribe(channel, query string) (*subscription, error) {
	s, err := newSubscription()
	if err != nil {
		return nil, err
	}
	ch, _ := syscall.UTF16PtrFromString(channel)
	q, err := syscall.UTF16PtrFromString(query)
	if err == nil {
		var e error
		s.h, _, e = procEvtSub.Call(0, uintptr(s.signal), uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)),
			0, 0, 0, evtSubscribeFuture)
		if s.h == 0 {
			err = e
		}
	}
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// createEvent is a manual-reset, unsignalled event.
func createEvent() (syscall.Handle, error) {
	h, _, err := procCreateEv.Call(0, 1, 0, 0)
	if h == 0 {
		return 0, err
	}
	return syscall.Handle(h), nil
}

func evtClose(h uintptr) { procEvtClose.Call(h) }

// read passes the subscription's events on until stop is set. A failure of
// the subscription loses the stream: the watcher becomes unavailable.
func (w *auditWatcher) read(s *subscription) {
	defer w.readers.Done()
	defer s.close()
	err := s.pump(func(raw []byte) {
		ev, err := parseAccessEvent(raw)
		if err != nil {
			return
		}
		if ev.pid == w.self {
			s.prove() // the log delivers: see prove
		}
		w.dispatch(ev)
	})
	if err != nil {
		w.lost(s, err)
	}
}

// pump calls each with every event's XML until stop is set (nil) or the
// subscription fails.
//
// It asks for events before it first waits. The event log raises a pull
// subscription's signal only after an EvtNext has come back empty, so a
// reader that waits for the signal first is never woken and reads nothing,
// with no error anywhere. After that first read it reads only when
// signalled: an EvtNext while the signal is down fails with
// ERROR_INVALID_OPERATION.
func (s *subscription) pump(each func(raw []byte)) error {
	handles := [2]syscall.Handle{s.stop, s.signal}
	batch := make([]uintptr, eventBatch)
	buf := make([]uint16, maxEventXML/2)
	skipped := false
	for {
		// Reset before draining: an event arriving meanwhile sets it again.
		procResetEv.Call(uintptr(s.signal))
		for s.h != 0 {
			var n uint32
			ok, _, err := procEvtNext.Call(s.h, eventBatch, uintptr(unsafe.Pointer(&batch[0])), 0, 0,
				uintptr(unsafe.Pointer(&n)))
			if ok == 0 {
				if errors.Is(err, errNoMoreItems) || errors.Is(err, errTimeout) {
					break
				}
				return fmt.Errorf("next: %w", err)
			}
			for _, h := range batch[:n] {
				raw, err := render(h, buf)
				evtClose(h)
				if errors.Is(err, errInsufficientBuf) && !skipped {
					skipped = true
					log.Printf("filedecoy: skipping events over %d bytes", maxEventXML)
				}
				if err != nil {
					continue
				}
				each(raw)
			}
			if r, _ := syscall.WaitForSingleObject(s.stop, 0); r == waitObject0 {
				return nil
			}
		}
		r, _, err := procWaitMany.Call(2, uintptr(unsafe.Pointer(&handles[0])), 0, waitInfinite)
		switch r {
		case waitObject0:
			return nil
		case waitObject0 + 1:
		default:
			return fmt.Errorf("wait: %w", err)
		}
	}
}

// render is the event's XML, as UTF-8, from at most maxEventXML bytes.
func render(h uintptr, buf []uint16) ([]byte, error) {
	var used, props uint32
	ok, _, err := procEvtRend.Call(0, h, evtRenderEventXML, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if ok == 0 {
		return nil, err
	}
	n := min(int(used)/2, len(buf))
	return []byte(syscall.UTF16ToString(buf[:n])), nil
}

// lost makes the watcher unavailable after its subscription failed, unless
// it was already stopped or replaced. It is retried at the next Watch
// (retriedEverySync), one try per sync.
func (w *auditWatcher) lost(s *subscription, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.sub != s {
		return
	}
	log.Printf("filedecoy: Security log: %v", err)
	w.stop() // the reader is returning; stop also ends one that is not
	w.st.step(watchRefused, reasonLogLost)
}

// accessEvent is the part of a 4663 the watcher uses.
type accessEvent struct {
	object, objectType string
	mask               uint32
	pid                int
	process, user      string
}

// errEvent means a rendered event is not a well-formed 4663.
var errEvent = errors.New("filedecoy: not a 4663 event")

// parseAccessEvent reads a rendered 4663. Nothing of it is logged.
func parseAccessEvent(raw []byte) (accessEvent, error) {
	var ev accessEvent
	if len(raw) > maxEventXML {
		return ev, errEvent
	}
	var x struct {
		EventID uint32 `xml:"System>EventID"`
		Data    []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"EventData>Data"`
	}
	if err := xml.Unmarshal(raw, &x); err != nil || x.EventID != event4663 {
		return ev, errEvent
	}
	var mask, pid string
	for _, d := range x.Data {
		v := strings.TrimSpace(d.Value)
		switch d.Name {
		case "ObjectName":
			ev.object = v
		case "ObjectType":
			ev.objectType = v
		case "AccessMask":
			mask = v
		case "ProcessId":
			pid = v
		case "ProcessName":
			ev.process = v
		case "SubjectUserName":
			ev.user = v
		}
	}
	m, err1 := parseHex(mask)
	p, err2 := parseHex(pid)
	if err1 != nil || err2 != nil || ev.object == "" {
		return accessEvent{}, errEvent
	}
	ev.mask, ev.pid = uint32(m), int(p)
	return ev, nil
}

func parseHex(s string) (uint64, error) {
	return strconv.ParseUint(strings.TrimPrefix(strings.ToLower(s), "0x"), 16, 32)
}

// dispatch reports a read of a decoy by another process. The opened file is
// identified by opening its name with no access to its data; a name that
// cannot be opened any more (the decoy was deleted since) is matched by path,
// without case.
func (w *auditWatcher) dispatch(ev accessEvent) {
	if ev.pid == w.self || ev.objectType != "File" || ev.mask&fileReadData == 0 {
		return
	}
	if w.scanners.has(ev.process) {
		w.scans.add(time.Now())
		return
	}
	actor := wire.Actor{User: ev.user, Pid: ev.pid}
	if ev.process != "" {
		actor.Process = filepath.Base(ev.process)
	}
	if id, err := fileIdentity(openable(ev.object)); err == nil {
		w.opened(id, func() wire.Actor { return actor })
		return
	}
	w.openedPath(ev.object, actor)
}

// defenderImages are Defender's engine, network inspection and core service;
// searchImages are the search indexer's hosts. Lower case.
var (
	defenderImages = []string{"msmpeng.exe", "nissrv.exe", "mpdefendercoreservice.exe"}
	searchImages   = []string{"searchindexer.exe", "searchprotocolhost.exe", "searchfilterhost.exe"}
)

// scannerSet is the real-time scanners and indexers whose reads are not
// opens, by exact image path, lower case, resolved once from the
// environment. Only folders a standard user cannot write to are named: not
// a prefix of System32 or SysWOW64 (spool\drivers\color and Tasks under
// them are user-writable), nor of Program Files.
type scannerSet struct {
	// exact are the full image paths: the search hosts in %SystemRoot%\System32
	// (and the 32-bit protocol and filter hosts in \SysWOW64), and Defender's
	// images in %ProgramFiles%\Windows Defender (and %ProgramW6432%'s, the
	// same folder seen from a 32-bit agent).
	exact map[string]bool
	// platforms are Defender's platform folders, each ending in `\`: an
	// image is one of defenderImages exactly one version folder below.
	platforms []string
}

// newScannerSet resolves the scanner images from the environment; an unset
// or relative variable adds nothing.
func newScannerSet() scannerSet {
	s := scannerSet{exact: map[string]bool{}}
	dir := func(env string, elem ...string) string {
		base := os.Getenv(env)
		if base == "" || !filepath.IsAbs(base) {
			return ""
		}
		return strings.ToLower(filepath.Join(append([]string{base}, elem...)...)) + `\`
	}
	add := func(d string, images ...string) {
		if d == "" {
			return
		}
		for _, image := range images {
			s.exact[d+image] = true
		}
	}
	add(dir("SystemRoot", "System32"), searchImages...)
	add(dir("SystemRoot", "SysWOW64"), "searchprotocolhost.exe", "searchfilterhost.exe")
	add(dir("ProgramFiles", "Windows Defender"), defenderImages...)
	add(dir("ProgramW6432", "Windows Defender"), defenderImages...)
	if d := dir("ProgramData", `Microsoft\Windows Defender\Platform`); d != "" {
		s.platforms = append(s.platforms, d)
	}
	return s
}

// has reports whether image (a 4663's full ProcessName) is one of the
// scanners, without case. A platform image's version folder is one name: no
// separator, and not . or ..
func (s scannerSet) has(image string) bool {
	if !filepath.IsAbs(image) || strings.Contains(image, `..`) || strings.Contains(image, `/`) {
		return false
	}
	p := strings.ToLower(image)
	if s.exact[p] {
		return true
	}
	for _, root := range s.platforms {
		rest, ok := strings.CutPrefix(p, root)
		if !ok {
			continue
		}
		version, name, ok := strings.Cut(rest, `\`)
		if !ok || version == "" || version == "." || strings.Contains(name, `\`) {
			continue
		}
		for _, image := range defenderImages {
			if name == image {
				return true
			}
		}
	}
	return false
}

// scanCount counts dropped scanner reads and logs the count at most once a
// minute, when the next one is dropped.
type scanCount struct {
	mu     sync.Mutex
	n      int // since the last log
	total  int
	logged time.Time
}

func (c *scanCount) add(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
	c.total++
	if now.Sub(c.logged) >= time.Minute {
		log.Printf("filedecoy: ignored %d reads of audited files by system scanners (%d in all)", c.n, c.total)
		c.n, c.logged = 0, now
	}
}

func (c *scanCount) dropped() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.total
}

// openable is a 4663 object name as CreateFile takes it: a volume the log
// names by device is reached through GLOBALROOT.
func openable(name string) string {
	if strings.HasPrefix(name, `\Device\`) {
		return `\\?\GLOBALROOT` + name
	}
	return name
}

// fileIdentity is the identity of the file at path, opened with
// FILE_READ_ATTRIBUTES only (no data access, so it is no read and is not
// audited as one) and without following a reparse point.
func fileIdentity(path string) (string, error) {
	h, err := openAttrs(path, fileReadAttributes)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	return handleIdentity(h)
}

func openAttrs(path string, access uint32) (syscall.Handle, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := syscall.CreateFile(p, access,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil,
		syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT|syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return h, nil
}

// readOneByte reads the first byte of the file at path, itself and not a
// reparse point's target: a read the file's audit entry records.
func readOneByte(path string) error {
	h, err := openAttrs(path, fileReadData)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	var b [1]byte
	var n uint32
	if err := syscall.ReadFile(h, b[:], &n, nil); err != nil && !errors.Is(err, syscall.ERROR_HANDLE_EOF) {
		return &os.PathError{Op: "read", Path: path, Err: err}
	}
	return nil
}

// errNotDecoy means the file at a decoy's path is not the decoy.
var errNotDecoy = errors.New("filedecoy: not the decoy")

// addReadAudit adds the agent's audit entry to the SACL of the file at path,
// keeping its other entries, when the file is plain and ours accepts its
// identity. The SACL is read and written on that one handle, so the entry
// lands on exactly the file checked.
func addReadAudit(path string, ours func(id string) bool) error {
	h, err := openAttrs(path, accessSystemSecurity|readControl|fileReadAttributes)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	if err := checkPlain(h); err != nil {
		return err
	}
	id, err := handleIdentity(h)
	if err != nil {
		return err
	}
	if !ours(id) {
		return errNotDecoy
	}
	var sacl *byte
	var sd uintptr
	if r, _, _ := procGetSI.Call(uintptr(h), seFileObject, saclSecurityInfo, 0, 0, 0,
		uintptr(unsafe.Pointer(&sacl)), uintptr(unsafe.Pointer(&sd))); r != 0 {
		return fmt.Errorf("get SACL: %w", syscall.Errno(r))
	}
	defer procLocalFre.Call(sd)
	var old []byte
	if sacl != nil {
		size := binary.LittleEndian.Uint16(unsafe.Slice(sacl, 4)[2:4])
		old = unsafe.Slice(sacl, size)
	}
	acl, err := withReadAudit(old)
	if err != nil || acl == nil {
		return err
	}
	if r, _, _ := procSetSI.Call(uintptr(h), seFileObject, saclSecurityInfo, 0, 0, 0,
		uintptr(unsafe.Pointer(&acl[0]))); r != 0 {
		return fmt.Errorf("set SACL: %w", syscall.Errno(r))
	}
	return nil
}

// readAuditACE is SYSTEM_AUDIT_ACE: Everyone, FILE_READ_DATA, success.
func readAuditACE() []byte {
	ace := []byte{systemAuditACEType, successfulAccessFlag, 0, 0, fileReadData, 0, 0, 0}
	ace = append(ace, everyoneSID...)
	binary.LittleEndian.PutUint16(ace[2:4], uint16(len(ace)))
	return ace
}

// withReadAudit returns acl (a SACL, nil for none) with the agent's entry
// added first and every other entry kept, or nil when acl already audits
// successful reads by Everyone on the file itself.
func withReadAudit(acl []byte) ([]byte, error) {
	ours := readAuditACE()
	if acl == nil {
		out := []byte{2, 0, 0, 0, 1, 0, 0, 0}
		binary.LittleEndian.PutUint16(out[2:4], uint16(8+len(ours)))
		return append(out, ours...), nil
	}
	if len(acl) < 8 {
		return nil, errors.New("filedecoy: short ACL")
	}
	size := int(binary.LittleEndian.Uint16(acl[2:4]))
	count := int(binary.LittleEndian.Uint16(acl[4:6]))
	if size < 8 || size > len(acl) {
		return nil, errors.New("filedecoy: bad ACL size")
	}
	for i, off := 0, 8; i < count; i++ {
		if off+4 > size {
			return nil, errors.New("filedecoy: ACL ends early")
		}
		aceSize := int(binary.LittleEndian.Uint16(acl[off+2 : off+4]))
		if aceSize < 4 || off+aceSize > size {
			return nil, errors.New("filedecoy: bad ACE size")
		}
		ace := acl[off : off+aceSize]
		if ace[0] == systemAuditACEType && ace[1]&successfulAccessFlag != 0 && ace[1]&inheritOnlyACEFlag == 0 &&
			aceSize >= 8+len(everyoneSID) && binary.LittleEndian.Uint32(ace[4:8])&fileReadData != 0 &&
			bytes.Equal(ace[8:8+len(everyoneSID)], everyoneSID) {
			return nil, nil
		}
		off += aceSize
	}
	if size+len(ours) > 0xFFFF {
		return nil, errors.New("filedecoy: ACL full")
	}
	out := append([]byte(nil), acl[:8]...)
	binary.LittleEndian.PutUint16(out[2:4], uint16(size+len(ours)))
	binary.LittleEndian.PutUint16(out[4:6], uint16(count+1))
	out = append(out, ours...)
	return append(out, acl[8:size]...), nil
}

// enableSecurityPrivilege enables SeSecurityPrivilege, which the SACLs, the
// audit policy and the Security log need. A token without it (not elevated)
// gives errNotAllAssigned.
func enableSecurityPrivilege() error {
	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return err
	}
	var tok syscall.Token
	if err := syscall.OpenProcessToken(proc, tokenAdjustPrivs|tokenQuery, &tok); err != nil {
		return err
	}
	defer tok.Close()
	name, _ := syscall.UTF16PtrFromString("SeSecurityPrivilege")
	var tp struct {
		count uint32
		luid  struct {
			low  uint32
			high int32
		}
		attrs uint32
	}
	if r, _, err := procLookupPV.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&tp.luid))); r == 0 {
		return err
	}
	tp.count, tp.attrs = 1, sePrivilegeEnabled
	r, _, err := procAdjustTP.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
	if r == 0 {
		return err
	}
	// AdjustTokenPrivileges succeeds without enabling a privilege the token
	// lacks: the last error tells.
	if errors.Is(err, errNotAllAssigned) {
		return errNotAllAssigned
	}
	return nil
}

// auditPolicy is AUDIT_POLICY_INFORMATION.
type auditPolicy struct {
	subcategory guid
	info        uint32
	category    guid
}

// fileSystemAuditInfo is the File System subcategory's auditing flags.
func fileSystemAuditInfo() (uint32, error) {
	var cur *auditPolicy
	sub := fileSystemSubcategory
	if r, _, err := procAuditQSP.Call(uintptr(unsafe.Pointer(&sub)), 1, uintptr(unsafe.Pointer(&cur))); r&0xff == 0 {
		return 0, fmt.Errorf("query: %w", err)
	}
	info := cur.info
	procAuditFre.Call(uintptr(unsafe.Pointer(cur)))
	return info, nil
}

// fileSystemAuditOn reports whether successes of the File System
// subcategory are audited.
func fileSystemAuditOn() (bool, error) {
	info, err := fileSystemAuditInfo()
	return info&auditSuccess != 0, err
}

// enableFileSystemAudit turns on success auditing of the File System
// subcategory, keeping failure auditing as it was.
func enableFileSystemAudit() error {
	info, err := fileSystemAuditInfo()
	if err != nil {
		return err
	}
	p := auditPolicy{subcategory: fileSystemSubcategory, info: info&auditFailure | auditSuccess, category: objectAccessCategory}
	if r, _, err := procAuditSSP.Call(uintptr(unsafe.Pointer(&p)), 1); r&0xff == 0 {
		return fmt.Errorf("set: %w", err)
	}
	return nil
}
