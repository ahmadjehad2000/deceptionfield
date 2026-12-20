package pcap

import (
	"net/netip"
	"sync"
	"time"
)

// Ring keeps the newest packets within a byte budget, in memory only.
type Ring struct {
	mu      sync.Mutex
	limit   int
	used    int
	packets []Packet
	head    int // Index of the oldest packet.
}

// NewRing holds at most limit bytes of packet data.
func NewRing(limit int) *Ring {
	return &Ring{limit: limit}
}

// Add appends p, dropping the oldest packets to stay within the limit.
func (r *Ring) Add(p Packet) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(p.Data) > r.limit {
		return
	}
	for r.used+len(p.Data) > r.limit && r.head < len(r.packets) {
		r.used -= len(r.packets[r.head].Data)
		r.packets[r.head] = Packet{}
		r.head++
	}
	// Compact once the dropped prefix is half the slice, so memory is reused.
	if r.head > 0 && r.head*2 >= len(r.packets) {
		r.packets = append(r.packets[:0], r.packets[r.head:]...)
		r.head = 0
	}
	r.packets = append(r.packets, p)
	r.used += len(p.Data)
}

// Bytes is the packet data held.
func (r *Ring) Bytes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.used
}

// Slice is the packets between from and to (inclusive) of one conversation:
// the peer's address with the decoy's port on the other side, in either
// direction.
func (r *Ring) Slice(peer netip.Addr, port uint16, from, to time.Time) []Packet {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Packet
	for _, p := range r.packets[r.head:] {
		if p.At.Before(from) || p.At.After(to) {
			continue
		}
		if Matches(p, peer, port) {
			out = append(out, p)
		}
	}
	return out
}

// Matches is whether p belongs to peer's conversation with a decoy port.
func Matches(p Packet, peer netip.Addr, port uint16) bool {
	peer = peer.Unmap()
	return (p.Src.Addr().Unmap() == peer && p.Dst.Port() == port) ||
		(p.Dst.Addr().Unmap() == peer && p.Src.Port() == port)
}
