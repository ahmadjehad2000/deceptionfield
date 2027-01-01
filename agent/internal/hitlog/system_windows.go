package hitlog

import (
	"io"
	"syscall"
	"time"
	"unsafe"
)

var (
	advapi32   = syscall.NewLazyDLL("advapi32.dll")
	register   = advapi32.NewProc("RegisterEventSourceW")
	deregister = advapi32.NewProc("DeregisterEventSource")
	reportTo   = advapi32.NewProc("ReportEventW")
)

// eventLog is the Application log, under the agent's name.
type eventLog struct{ handle uintptr }

func openSystem(program string) (io.WriteCloser, error) {
	source, err := syscall.UTF16PtrFromString(program)
	if err != nil {
		return nil, err
	}
	h, _, err := register.Call(0, uintptr(unsafe.Pointer(source)))
	if h == 0 {
		return nil, err
	}
	return eventLog{h}, nil
}

func (e eventLog) Write(b []byte) (int, error) {
	text, err := syscall.UTF16PtrFromString(string(b))
	if err != nil {
		return 0, err
	}
	const warningType, number = 2, 1
	if ok, _, err := reportTo.Call(e.handle, warningType, 0, number, 0, 1, 0, uintptr(unsafe.Pointer(&text)), 0); ok == 0 {
		return 0, err
	}
	return len(b), nil
}

func (e eventLog) Close() error {
	deregister.Call(e.handle)
	return nil
}

// systemHead: the Event Log dates and names its entries itself.
func systemHead(int, time.Time, string) string { return "" }
