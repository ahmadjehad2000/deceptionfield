package pcap

import "encoding/binary"

// Run interprets prog over packet as the kernel would, for the opcodes Filter
// emits: the bytes to keep (0 drops it). A load past the packet's end drops
// it, as the kernel does.
func Run(prog []Instruction, packet []byte) uint32 {
	var acc, x uint32
	load := func(at uint32, size uint32) (uint32, bool) {
		if uint64(at)+uint64(size) > uint64(len(packet)) {
			return 0, false
		}
		switch size {
		case 1:
			return uint32(packet[at]), true
		case 2:
			return uint32(binary.BigEndian.Uint16(packet[at:])), true
		default:
			return binary.BigEndian.Uint32(packet[at:]), true
		}
	}
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		var ok = true
		switch in.Code {
		case opLdH:
			acc, ok = load(in.K, 2)
		case opLdB:
			acc, ok = load(in.K, 1)
		case opLdHX:
			acc, ok = load(x+in.K, 2)
		case opLdxK:
			x = in.K
		case opLdxMS:
			var b uint32
			b, ok = load(in.K, 1)
			x = 4 * (b & 0xf)
		case opJa:
			pc += int(in.K)
		case opJeqK:
			if acc == in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case opJsetK:
			if acc&in.K != 0 {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case opRetK:
			return in.K
		default:
			return 0
		}
		if !ok {
			return 0
		}
	}
	return 0
}
