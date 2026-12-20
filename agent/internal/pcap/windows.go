//go:build windows

package pcap

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// maxAdapters is how many Npcap adapters the capture opens.
const maxAdapters = 4

// wpcap is Npcap's DLL in its own folder: loaded by full path, never from
// the search path, and never bundled (Npcap's free licence forbids it).
var wpcap = syscall.NewLazyDLL(filepath.Join(os.Getenv("SystemRoot"), "System32", "Npcap", "wpcap.dll"))

var (
	pcapFindAllDevs = wpcap.NewProc("pcap_findalldevs")
	pcapFreeAllDevs = wpcap.NewProc("pcap_freealldevs")
	pcapOpenLive    = wpcap.NewProc("pcap_open_live")
	pcapDatalink    = wpcap.NewProc("pcap_datalink")
	pcapSetFilter   = wpcap.NewProc("pcap_setfilter")
	pcapNextEx      = wpcap.NewProc("pcap_next_ex")
	pcapStats       = wpcap.NewProc("pcap_stats")
	pcapClose       = wpcap.NewProc("pcap_close")
	pcapSendPacket  = wpcap.NewProc("pcap_sendpacket")
)

// pcapIf is struct pcap_if.
type pcapIf struct {
	Next        *pcapIf
	Name        *byte
	Description *byte
	Addresses   unsafe.Pointer
	Flags       uint32
}

// pcapPkthdr is struct pcap_pkthdr on Windows, where long is 32 bits.
type pcapPkthdr struct {
	Sec, Usec int32
	Caplen    uint32
	Len       uint32
}

type bpfProgram struct {
	Len   uint32
	Insns *Instruction
}

const pcapIfLoopback = 0x1

func cString(p *byte) string {
	if p == nil {
		return ""
	}
	var b []byte
	for ptr := unsafe.Pointer(p); *(*byte)(ptr) != 0; ptr = unsafe.Add(ptr, 1) {
		b = append(b, *(*byte)(ptr))
	}
	return string(b)
}

func npcapAdapters() ([]string, error) {
	if err := wpcap.Load(); err != nil {
		return nil, errors.New("pcap: Npcap is not installed")
	}
	var all *pcapIf
	errbuf := make([]byte, 256)
	if r, _, _ := pcapFindAllDevs.Call(uintptr(unsafe.Pointer(&all)), uintptr(unsafe.Pointer(&errbuf[0]))); int32(r) != 0 {
		return nil, fmt.Errorf("pcap: Npcap lists no adapters: %s", cString(&errbuf[0]))
	}
	defer pcapFreeAllDevs.Call(uintptr(unsafe.Pointer(all)))
	var out []string
	for d := all; d != nil && len(out) < maxAdapters; d = d.Next {
		if d.Flags&pcapIfLoopback != 0 || d.Addresses == nil {
			continue
		}
		out = append(out, cString(d.Name))
	}
	if len(out) == 0 {
		return nil, errors.New("pcap: Npcap lists no adapter with an address")
	}
	return out, nil
}

func pktmonPath() (string, bool) {
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "PktMon.exe")
	_, err := os.Stat(path)
	return path, err == nil
}

// probe prefers Npcap, then the built-in pktmon (Windows 10 2004 and later,
// Windows Server 2022).
func probe() (string, bool, error) {
	if _, err := npcapAdapters(); err == nil {
		return "npcap", true, nil
	}
	if _, ok := pktmonPath(); ok {
		return "pktmon", true, nil
	}
	return "none", false, errors.New("pcap: neither Npcap nor pktmon is available: run the capture setup script")
}

func newBackend() (Backend, error) {
	if _, err := npcapAdapters(); err == nil {
		return &npcap{}, nil
	}
	if path, ok := pktmonPath(); ok {
		dir := filepath.Join(os.Getenv("ProgramData"), "Deceptionfield", "pktmon")
		return &pktmon{exe: path, dir: dir}, nil
	}
	return nil, ErrNoBackend
}

// --- Npcap --------------------------------------------------------------------------------------------------------

type npcap struct {
	handles []uintptr
	done    chan struct{}
	wg      sync.WaitGroup
	packets atomic.Uint64
}

func (n *npcap) Name() string { return "npcap" }

func (n *npcap) Start(ports []uint16, snaplen uint32, _ int, deliver func(Packet)) error {
	prog, err := Filter(ports, snaplen)
	if err != nil {
		return err
	}
	names, err := npcapAdapters()
	if err != nil {
		return err
	}
	n.done = make(chan struct{})
	program := bpfProgram{Len: uint32(len(prog)), Insns: &prog[0]}
	for _, name := range names {
		errbuf := make([]byte, 256)
		cname := append([]byte(name), 0)
		h, _, _ := pcapOpenLive.Call(uintptr(unsafe.Pointer(&cname[0])), uintptr(snaplen), 0, 1000,
			uintptr(unsafe.Pointer(&errbuf[0])))
		if h == 0 {
			n.Stop()
			return fmt.Errorf("pcap: Npcap could not open %s: %s", name, cString(&errbuf[0]))
		}
		if link, _, _ := pcapDatalink.Call(h); link != LinkEthernet {
			pcapClose.Call(h)
			continue
		}
		if r, _, _ := pcapSetFilter.Call(h, uintptr(unsafe.Pointer(&program))); int32(r) != 0 {
			pcapClose.Call(h)
			n.Stop()
			return fmt.Errorf("pcap: Npcap refused the filter on %s", name)
		}
		n.handles = append(n.handles, h)
		n.wg.Add(1)
		go n.read(h, deliver)
	}
	if len(n.handles) == 0 {
		return errors.New("pcap: no Ethernet adapter to capture on")
	}
	return nil
}

func (n *npcap) read(h uintptr, deliver func(Packet)) {
	defer n.wg.Done()
	for {
		select {
		case <-n.done:
			return
		default:
		}
		var hdr *pcapPkthdr
		var data *byte
		r, _, _ := pcapNextEx.Call(h, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)))
		switch int32(r) {
		case 1:
			bytes := unsafe.Slice(data, hdr.Caplen)
			at := time.Unix(int64(hdr.Sec), int64(hdr.Usec)*1000).UTC()
			if p, ok := NewPacket(at, bytes, int(hdr.Len)); ok {
				n.packets.Add(1)
				deliver(p)
			}
		case 0:
			continue // Timeout: check for stop.
		default:
			return
		}
	}
}

func (n *npcap) Stats() (uint64, uint64) {
	var dropped uint64
	for _, h := range n.handles {
		var st struct{ Recv, Drop, IfDrop uint32 }
		if r, _, _ := pcapStats.Call(h, uintptr(unsafe.Pointer(&st))); int32(r) == 0 {
			dropped += uint64(st.Drop) + uint64(st.IfDrop)
		}
	}
	return n.packets.Load(), dropped
}

func (n *npcap) Stop() error {
	if n.done != nil {
		close(n.done)
		n.done = nil
	}
	n.wg.Wait()
	for _, h := range n.handles {
		pcapClose.Call(h)
	}
	n.handles = nil
	return nil
}

// --- pktmon -------------------------------------------------------------------------------------------------------

// pktmon drives Windows' built-in packet monitor. It is one session for the
// whole system, so the agent owns it while capture is on. Its circular log is
// an ETL file in the agent's ProgramData folder (SYSTEM and Administrators
// only); a slice stops it, converts the log to pcapng, reads and deletes both,
// and starts it again, so packets in that second are missed.
type pktmon struct {
	exe      string
	dir      string
	ports    []uint16
	snaplen  uint32
	ringMB   int
	mu       sync.Mutex
	captured atomic.Uint64
}

func (p *pktmon) Name() string { return "pktmon" }

func (p *pktmon) run(args ...string) error {
	out, err := exec.Command(p.exe, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("pcap: pktmon %s: %v: %s", args[0], err, string(out))
	}
	return nil
}

func (p *pktmon) etl() string { return filepath.Join(p.dir, "capture.etl") }

func (p *pktmon) start() error {
	return p.run("start", "--capture", "--pkt-size", fmt.Sprint(p.snaplen), "--file-name", p.etl(),
		"--file-size", fmt.Sprint(p.ringMB), "--log-mode", "circular")
}

func (p *pktmon) Start(ports []uint16, snaplen uint32, ringBytes int, _ func(Packet)) error {
	if err := os.MkdirAll(p.dir, 0o700); err != nil {
		return fmt.Errorf("pcap: %w", err)
	}
	p.ports, p.snaplen, p.ringMB = ports, snaplen, max(ringBytes>>20, 8)
	p.run("stop")
	if err := p.run("filter", "remove"); err != nil {
		return err
	}
	for _, port := range ports {
		if err := p.run("filter", "add", fmt.Sprintf("DF%d", port), "-p", fmt.Sprint(port)); err != nil {
			return err
		}
	}
	return p.start()
}

func (p *pktmon) Snapshot() ([]Packet, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.run("stop"); err != nil {
		return nil, err
	}
	out := filepath.Join(p.dir, "slice.pcapng")
	defer os.Remove(out)
	convErr := p.run("etl2pcap", p.etl(), "--out", out)
	os.Remove(p.etl())
	if err := p.start(); err != nil {
		return nil, err
	}
	if convErr != nil {
		return nil, convErr
	}
	f, err := os.Open(out)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	packets, err := Read(f)
	p.captured.Add(uint64(len(packets)))
	return packets, err
}

func (p *pktmon) Stats() (uint64, uint64) { return p.captured.Load(), 0 }

func (p *pktmon) Stop() error {
	err := p.run("stop")
	p.run("filter", "remove")
	os.Remove(p.etl())
	return err
}
