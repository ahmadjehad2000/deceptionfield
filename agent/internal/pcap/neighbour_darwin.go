//go:build darwin

package pcap

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"unsafe"
)

type bpfNeighbours struct {
	f    *os.File
	done chan struct{}
	wg   sync.WaitGroup
}

// WatchNeighbours opens a BPF device on the interface name with
// NeighbourFilter; deliver gets each frame another host sent.
func WatchNeighbours(name string, _ int, deliver func(frame []byte)) (Neighbours, error) {
	f, err := openBPF()
	if err != nil {
		return nil, fmt.Errorf("pcap: /dev/bpf: %w (the agent must run as root)", err)
	}
	prog := NeighbourFilter()
	size := uint32(1 << 16)
	var ifr [32]byte
	copy(ifr[:16], name)
	one, zero := uint32(1), uint32(0)
	program := syscall.BpfProgram{Len: uint32(len(prog)), Insns: (*syscall.BpfInsn)(unsafe.Pointer(&prog[0]))}
	tv := syscall.Timeval{Sec: 1}
	for _, step := range []struct {
		req uint
		arg unsafe.Pointer
	}{
		{syscall.BIOCSBLEN, unsafe.Pointer(&size)},
		{syscall.BIOCSETIF, unsafe.Pointer(&ifr)},
		{syscall.BIOCIMMEDIATE, unsafe.Pointer(&one)},
		{syscall.BIOCSSEESENT, unsafe.Pointer(&zero)}, // Not this host's own frames.
		{syscall.BIOCSHDRCMPLT, unsafe.Pointer(&one)}, // Frames are sent with the source MAC given.
		{syscall.BIOCSRTIMEOUT, unsafe.Pointer(&tv)},
		{syscall.BIOCSETF, unsafe.Pointer(&program)},
		{syscall.BIOCGBLEN, unsafe.Pointer(&size)},
	} {
		if err := ioctl(f, step.req, step.arg); err != nil {
			f.Close()
			return nil, fmt.Errorf("pcap: bpf on %s: %w", name, err)
		}
	}
	n := &bpfNeighbours{f: f, done: make(chan struct{})}
	n.wg.Add(1)
	go n.read(int(size), deliver)
	return n, nil
}

func (n *bpfNeighbours) read(size int, deliver func([]byte)) {
	defer n.wg.Done()
	buf := make([]byte, size)
	for {
		select {
		case <-n.done:
			return
		default:
		}
		got, err := n.f.Read(buf)
		if err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) {
				continue
			}
			return
		}
		for at := 0; at < got; {
			hdr := (*syscall.BpfHdr)(unsafe.Pointer(&buf[at]))
			start, end := at+int(hdr.Hdrlen), at+int(hdr.Hdrlen)+int(hdr.Caplen)
			if end > got {
				break
			}
			deliver(append([]byte(nil), buf[start:end]...))
			at += align(int(hdr.Hdrlen) + int(hdr.Caplen))
		}
	}
}

func (n *bpfNeighbours) Send(frame []byte) error {
	_, err := n.f.Write(frame)
	return err
}

func (n *bpfNeighbours) Close() error {
	close(n.done)
	err := n.f.Close()
	n.wg.Wait()
	return err
}
