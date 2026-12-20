//go:build darwin

package pcap

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// maxInterfaces is how many interfaces the macOS capture opens a BPF device on.
const maxInterfaces = 4

// bpfCapture reads /dev/bpf devices, one per Ethernet-like interface.
type bpfCapture struct {
	files   []*os.File
	done    chan struct{}
	wg      sync.WaitGroup
	packets atomic.Uint64
	dropped atomic.Uint64
}

func newBackend() (Backend, error) {
	if _, ok, err := probe(); !ok {
		return nil, err
	}
	return &bpfCapture{}, nil
}

func openBPF() (*os.File, error) {
	var last error
	for i := 0; i < 256; i++ {
		f, err := os.OpenFile(fmt.Sprintf("/dev/bpf%d", i), os.O_RDWR, 0)
		if err == nil {
			return f, nil
		}
		last = err
		if !errors.Is(err, syscall.EBUSY) {
			break
		}
	}
	return nil, last
}

// probe opens and closes a BPF device: the agent runs as root under launchd.
func probe() (string, bool, error) {
	f, err := openBPF()
	if err != nil {
		return "bpf", false, fmt.Errorf("pcap: /dev/bpf: %w (the agent must run as root)", err)
	}
	f.Close()
	return "bpf", true, nil
}

func (b *bpfCapture) Name() string { return "bpf" }

func ioctl(f *os.File, req uint, arg unsafe.Pointer) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(req), uintptr(arg)); errno != 0 {
		return errno
	}
	return nil
}

func interfaces() []string {
	found, _ := net.Interfaces()
	var out []string
	for _, ifc := range found {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || len(ifc.HardwareAddr) != 6 {
			continue
		}
		if addrs, _ := ifc.Addrs(); len(addrs) == 0 {
			continue
		}
		out = append(out, ifc.Name)
		if len(out) == maxInterfaces {
			break
		}
	}
	return out
}

func (b *bpfCapture) Start(ports []uint16, snaplen uint32, _ int, deliver func(Packet)) error {
	prog, err := Filter(ports, snaplen)
	if err != nil {
		return err
	}
	names := interfaces()
	if len(names) == 0 {
		return errors.New("pcap: no Ethernet interface is up")
	}
	b.done = make(chan struct{})
	for _, name := range names {
		f, err := openBPF()
		if err != nil {
			b.Stop()
			return fmt.Errorf("pcap: /dev/bpf: %w", err)
		}
		size := uint32(1 << 20)
		var ifr [32]byte
		copy(ifr[:16], name)
		one := uint32(1)
		program := syscall.BpfProgram{Len: uint32(len(prog)), Insns: (*syscall.BpfInsn)(unsafe.Pointer(&prog[0]))}
		tv := syscall.Timeval{Sec: 1}
		for _, step := range []struct {
			req uint
			arg unsafe.Pointer
		}{
			{syscall.BIOCSBLEN, unsafe.Pointer(&size)},
			{syscall.BIOCSETIF, unsafe.Pointer(&ifr)},
			{syscall.BIOCIMMEDIATE, unsafe.Pointer(&one)},
			{syscall.BIOCSRTIMEOUT, unsafe.Pointer(&tv)},
			{syscall.BIOCSETF, unsafe.Pointer(&program)},
			{syscall.BIOCGBLEN, unsafe.Pointer(&size)},
		} {
			if err := ioctl(f, step.req, step.arg); err != nil {
				f.Close()
				b.Stop()
				return fmt.Errorf("pcap: bpf on %s: %w", name, err)
			}
		}
		b.files = append(b.files, f)
		b.wg.Add(1)
		go b.read(f, int(size), snaplen, deliver)
	}
	return nil
}

func align(n int) int { return (n + 3) &^ 3 } // BPF_WORDALIGN on macOS: sizeof(int32).

func (b *bpfCapture) read(f *os.File, size int, snaplen uint32, deliver func(Packet)) {
	defer b.wg.Done()
	buf := make([]byte, size)
	for {
		select {
		case <-b.done:
			return
		default:
		}
		n, err := f.Read(buf)
		if err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) {
				continue
			}
			return
		}
		for at := 0; at < n; {
			hdr := (*syscall.BpfHdr)(unsafe.Pointer(&buf[at]))
			start, end := at+int(hdr.Hdrlen), at+int(hdr.Hdrlen)+int(hdr.Caplen)
			if end > n {
				break
			}
			when := time.Unix(int64(hdr.Tstamp.Sec), int64(hdr.Tstamp.Usec)*1000).UTC()
			data := buf[start:end]
			if uint32(len(data)) > snaplen {
				data = data[:snaplen]
			}
			if p, ok := NewPacket(when, data, int(hdr.Datalen)); ok {
				b.packets.Add(1)
				deliver(p)
			}
			at += align(int(hdr.Hdrlen) + int(hdr.Caplen))
		}
	}
}

func (b *bpfCapture) Stats() (uint64, uint64) {
	var dropped uint64
	for _, f := range b.files {
		var st syscall.BpfStat
		if ioctl(f, syscall.BIOCGSTATS, unsafe.Pointer(&st)) == nil {
			dropped += uint64(st.Drop)
		}
	}
	return b.packets.Load(), dropped
}

func (b *bpfCapture) Stop() error {
	if b.done != nil {
		close(b.done)
		b.done = nil
	}
	for _, f := range b.files {
		f.Close()
	}
	b.wg.Wait()
	b.files = nil
	return nil
}
