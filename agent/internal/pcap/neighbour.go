package pcap

// NeighbourFilter is a program for Ethernet frames that accepts ARP and
// ICMPv6 neighbour solicitations and advertisements (without extension
// headers) and drops everything else: what a decoy host needs to see who asks
// for its address.
func NeighbourFilter() []Instruction {
	a := &asm{labels: map[string]int{}}
	a.op(opLdH, 12) // Ethertype.
	a.jump(opJeqK, etherARP, "accept", "")
	a.jump(opJeqK, etherIPv6, "", "drop")
	a.op(opLdB, 20) // Next header.
	a.jump(opJeqK, protoICMPv6, "", "drop")
	a.op(opLdB, 54) // ICMPv6 type.
	a.jump(opJeqK, 135, "accept", "")
	a.jump(opJeqK, 136, "accept", "drop")
	a.label("drop")
	a.op(opRetK, 0)
	a.label("accept")
	a.op(opRetK, NeighbourSnaplen)
	prog, err := a.done()
	if err != nil {
		panic(err) // A fixed program.
	}
	return prog
}

const (
	etherARP    = 0x0806
	protoICMPv6 = 58
	// NeighbourSnaplen is enough for an ARP packet or a neighbour
	// solicitation with its link-layer option.
	NeighbourSnaplen = 128
)

// Neighbours watches one interface's ARP and neighbour discovery frames
// (WatchNeighbours) and sends frames on it.
type Neighbours interface {
	Send(frame []byte) error
	Close() error
}
