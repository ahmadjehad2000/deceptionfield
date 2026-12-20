// Package pcap captures the packets of decoy connections only, on Linux
// (AF_PACKET), macOS (/dev/bpf) and Windows (Npcap, or pktmon without it),
// into a ring in memory, and cuts the packets of one connection out of it as
// pcapng (docs/packet-capture.md). It is off unless the manager turns it on.
//
// The kernel filter (Filter) passes only TCP and UDP whose port is a decoy
// port, so nothing else on the host is copied out of the kernel, and the
// slice that leaves the host (Slice) holds only one peer's packets to one
// decoy port. Nothing is written to the host's disk.
//
// WatchNeighbours is separate: on macOS and Windows it gives a decoy host's
// listener the LAN's ARP and IPv6 neighbour discovery frames (NeighbourFilter
// passes nothing else) and sends its ARP probes. It keeps no packets.
package pcap

import "fmt"

// Instruction is one classic BPF instruction (struct sock_filter, struct
// bpf_insn): the same layout on Linux, the BSDs and in WinPcap/Npcap.
type Instruction struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

// Classic BPF opcodes used here.
const (
	opLdH   = 0x28 // ldh [k]
	opLdB   = 0x30 // ldb [k]
	opLdHX  = 0x48 // ldh [x+k]
	opLdxK  = 0x01 // ldx #k
	opLdxMS = 0xb1 // ldx 4*([k]&0xf)
	opJa    = 0x05 // ja k
	opJeqK  = 0x15 // jeq #k, jt, jf
	opJsetK = 0x45 // jset #k, jt, jf
	opRetK  = 0x06 // ret #k
)

// LinkEthernet is DLT_EN10MB / LINKTYPE_ETHERNET, the only link type the
// filter and the slicer read.
const LinkEthernet = 1

const (
	etherIPv4 = 0x0800
	etherIPv6 = 0x86dd
	protoTCP  = 6
	protoUDP  = 17
	// MaxPorts is the most decoy ports one filter holds.
	MaxPorts = 64
)

// asm builds a program with named jump targets, resolved by done.
type asm struct {
	prog   []Instruction
	labels map[string]int
	fixes  []fix
}

type fix struct {
	at       int
	tru, fal string // "" means fall through (0)
	always   string // for ja
}

func (a *asm) label(name string) { a.labels[name] = len(a.prog) }

func (a *asm) op(code uint16, k uint32) { a.prog = append(a.prog, Instruction{Code: code, K: k}) }

func (a *asm) jump(code uint16, k uint32, tru, fal string) {
	a.fixes = append(a.fixes, fix{at: len(a.prog), tru: tru, fal: fal})
	a.prog = append(a.prog, Instruction{Code: code, K: k})
}

func (a *asm) ja(to string) {
	a.fixes = append(a.fixes, fix{at: len(a.prog), always: to})
	a.prog = append(a.prog, Instruction{Code: opJa})
}

func (a *asm) done() ([]Instruction, error) {
	offset := func(from int, name string) (int, error) {
		if name == "" {
			return 0, nil
		}
		to, ok := a.labels[name]
		if !ok || to <= from {
			return 0, fmt.Errorf("pcap: bad jump to %q", name)
		}
		return to - from - 1, nil
	}
	for _, f := range a.fixes {
		if f.always != "" {
			d, err := offset(f.at, f.always)
			if err != nil {
				return nil, err
			}
			a.prog[f.at].K = uint32(d)
			continue
		}
		t, err := offset(f.at, f.tru)
		if err != nil {
			return nil, err
		}
		e, err := offset(f.at, f.fal)
		if err != nil {
			return nil, err
		}
		if t > 255 || e > 255 {
			return nil, fmt.Errorf("pcap: jump too long")
		}
		a.prog[f.at].Jt, a.prog[f.at].Jf = uint8(t), uint8(e)
	}
	return a.prog, nil
}

// Filter is a program for Ethernet frames that accepts snaplen bytes of an
// IPv4 or IPv6 TCP or UDP packet whose source or destination port is one of
// ports, and drops everything else: IPv4 fragments after the first, IPv6 with
// extension headers, and every other protocol. ports holds 1 to MaxPorts.
func Filter(ports []uint16, snaplen uint32) ([]Instruction, error) {
	if len(ports) == 0 || len(ports) > MaxPorts {
		return nil, fmt.Errorf("pcap: a filter takes 1 to %d ports, not %d", MaxPorts, len(ports))
	}
	a := &asm{labels: map[string]int{}}
	a.op(opLdH, 12) // Ethertype.
	a.jump(opJeqK, etherIPv4, "ipv4", "")
	a.jump(opJeqK, etherIPv6, "ipv6", "drop")

	a.label("ipv4")
	a.op(opLdB, 23) // Protocol.
	a.jump(opJeqK, protoTCP, "v4ok", "")
	a.jump(opJeqK, protoUDP, "v4ok", "drop")
	a.label("v4ok")
	a.op(opLdH, 20)                     // Flags and fragment offset.
	a.jump(opJsetK, 0x1fff, "drop", "") // A later fragment: no ports in it.
	a.op(opLdxMS, 14)                   // X = IPv4 header length.
	a.ja("ports")

	a.label("ipv6")
	a.op(opLdB, 20) // Next header.
	a.jump(opJeqK, protoTCP, "v6ok", "")
	a.jump(opJeqK, protoUDP, "v6ok", "drop")
	a.label("v6ok")
	a.op(opLdxK, 40) // X = IPv6 header length.

	a.label("ports")
	a.op(opLdHX, 14) // Source port.
	for _, p := range ports {
		a.jump(opJeqK, uint32(p), "accept", "")
	}
	a.op(opLdHX, 16) // Destination port.
	for i, p := range ports {
		if i == len(ports)-1 {
			a.jump(opJeqK, uint32(p), "accept", "drop")
		} else {
			a.jump(opJeqK, uint32(p), "accept", "")
		}
	}
	a.label("drop")
	a.op(opRetK, 0)
	a.label("accept")
	a.op(opRetK, snaplen)
	return a.done()
}
