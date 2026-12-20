//go:build windows

package pcap

import (
	"errors"
	"fmt"
	"sync"
	"syscall"
	"unsafe"
)

type npcapNeighbours struct {
	h    uintptr
	mu   sync.Mutex // pcap_sendpacket and pcap_close
	done chan struct{}
	wg   sync.WaitGroup
}

// adapterName is the Npcap device of the interface with index: Windows names
// an adapter by a GUID, which GetAdaptersInfo pairs with the index.
func adapterName(index int) (string, error) {
	size := uint32(16 * 1024)
	for tries := 0; tries < 3; tries++ {
		buf := make([]byte, size)
		info := (*syscall.IpAdapterInfo)(unsafe.Pointer(&buf[0]))
		err := syscall.GetAdaptersInfo(info, &size)
		if err == syscall.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return "", err
		}
		for a := info; a != nil; a = a.Next {
			if int(a.Index) == index {
				n := 0
				for n < len(a.AdapterName) && a.AdapterName[n] != 0 {
					n++
				}
				return `\Device\NPF_` + string(a.AdapterName[:n]), nil
			}
		}
		return "", fmt.Errorf("pcap: no adapter has index %d", index)
	}
	return "", errors.New("pcap: the adapter list keeps growing")
}

// WatchNeighbours opens the Npcap adapter of the interface with index, with
// NeighbourFilter; deliver gets each frame another host sent. Without Npcap
// it fails: pktmon cannot send frames or deliver them as they come.
func WatchNeighbours(_ string, index int, deliver func(frame []byte)) (Neighbours, error) {
	if err := wpcap.Load(); err != nil {
		return nil, errors.New("pcap: Npcap is not installed")
	}
	name, err := adapterName(index)
	if err != nil {
		return nil, err
	}
	errbuf := make([]byte, 256)
	cname := append([]byte(name), 0)
	h, _, _ := pcapOpenLive.Call(uintptr(unsafe.Pointer(&cname[0])), NeighbourSnaplen, 0, 500,
		uintptr(unsafe.Pointer(&errbuf[0])))
	if h == 0 {
		return nil, fmt.Errorf("pcap: Npcap could not open %s: %s", name, cString(&errbuf[0]))
	}
	prog := NeighbourFilter()
	program := bpfProgram{Len: uint32(len(prog)), Insns: &prog[0]}
	if link, _, _ := pcapDatalink.Call(h); link != LinkEthernet {
		pcapClose.Call(h)
		return nil, fmt.Errorf("pcap: %s is not Ethernet", name)
	}
	if r, _, _ := pcapSetFilter.Call(h, uintptr(unsafe.Pointer(&program))); int32(r) != 0 {
		pcapClose.Call(h)
		return nil, fmt.Errorf("pcap: Npcap refused the filter on %s", name)
	}
	n := &npcapNeighbours{h: h, done: make(chan struct{})}
	n.wg.Add(1)
	go n.read(deliver)
	return n, nil
}

func (n *npcapNeighbours) read(deliver func([]byte)) {
	defer n.wg.Done()
	for {
		select {
		case <-n.done:
			return
		default:
		}
		var hdr *pcapPkthdr
		var data *byte
		r, _, _ := pcapNextEx.Call(n.h, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)))
		switch int32(r) {
		case 1:
			deliver(append([]byte(nil), unsafe.Slice(data, hdr.Caplen)...))
		case 0:
			continue
		default:
			return
		}
	}
}

func (n *npcapNeighbours) Send(frame []byte) error {
	if len(frame) == 0 {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if r, _, _ := pcapSendPacket.Call(n.h, uintptr(unsafe.Pointer(&frame[0])), uintptr(len(frame))); int32(r) != 0 {
		return errors.New("pcap: Npcap could not send")
	}
	return nil
}

func (n *npcapNeighbours) Close() error {
	close(n.done)
	n.wg.Wait()
	pcapClose.Call(n.h)
	return nil
}
