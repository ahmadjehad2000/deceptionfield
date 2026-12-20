//go:build linux

package pcap

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	ethPAll          = 0x0003
	solPacket        = 263
	packetStatistics = 6
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// afPacket captures on every interface through one AF_PACKET socket.
type afPacket struct {
	fd      int
	done    chan struct{}
	wg      sync.WaitGroup
	packets atomic.Uint64
	dropped atomic.Uint64
}

func newBackend() (Backend, error) {
	if _, ok, err := probe(); !ok {
		return nil, err
	}
	return &afPacket{fd: -1}, nil
}

// probe opens and closes a packet socket: it needs root or CAP_NET_RAW.
func probe() (string, bool, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
	if err != nil {
		return "af_packet", false, fmt.Errorf("pcap: packet socket: %w (the agent needs root or CAP_NET_RAW)", err)
	}
	syscall.Close(fd)
	return "af_packet", true, nil
}

func (a *afPacket) Name() string { return "af_packet" }

func (a *afPacket) Start(ports []uint16, snaplen uint32, _ int, deliver func(Packet)) error {
	prog, err := Filter(ports, snaplen)
	if err != nil {
		return err
	}
	// Protocol 0 receives nothing until bind, so no packet arrives before the
	// filter is attached.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
	if err != nil {
		return fmt.Errorf("pcap: packet socket: %w", err)
	}
	fprog := syscall.SockFprog{Len: uint16(len(prog)), Filter: (*syscall.SockFilter)(unsafe.Pointer(&prog[0]))}
	if _, _, errno := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET,
		syscall.SO_ATTACH_FILTER, uintptr(unsafe.Pointer(&fprog)), unsafe.Sizeof(fprog), 0); errno != 0 {
		syscall.Close(fd)
		return fmt.Errorf("pcap: attach filter: %w", errno)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(ethPAll)}); err != nil {
		syscall.Close(fd)
		return fmt.Errorf("pcap: bind packet socket: %w", err)
	}
	tv := syscall.Timeval{Sec: 1}
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	a.fd, a.done = fd, make(chan struct{})
	a.wg.Add(1)
	go a.read(snaplen, deliver)
	return nil
}

func (a *afPacket) read(snaplen uint32, deliver func(Packet)) {
	defer a.wg.Done()
	buf := make([]byte, 65536)
	for {
		select {
		case <-a.done:
			return
		default:
		}
		n, _, err := syscall.Recvfrom(a.fd, buf, syscall.MSG_TRUNC)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
				continue
			}
			return
		}
		keep := n
		if keep > len(buf) {
			keep = len(buf)
		}
		if uint32(keep) > snaplen {
			keep = int(snaplen)
		}
		if p, ok := NewPacket(time.Now().UTC(), buf[:keep], n); ok {
			a.packets.Add(1)
			deliver(p)
		}
	}
}

func (a *afPacket) Stats() (uint64, uint64) {
	if a.fd >= 0 {
		var st struct{ Packets, Drops uint32 }
		size := uint32(unsafe.Sizeof(st))
		if _, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(a.fd), solPacket, packetStatistics,
			uintptr(unsafe.Pointer(&st)), uintptr(unsafe.Pointer(&size)), 0); errno == 0 {
			a.dropped.Add(uint64(st.Drops)) // The kernel resets these on each read.
		}
	}
	return a.packets.Load(), a.dropped.Load()
}

func (a *afPacket) Stop() error {
	if a.done == nil {
		return nil
	}
	close(a.done)
	a.wg.Wait()
	err := syscall.Close(a.fd)
	a.fd, a.done = -1, nil
	return err
}
