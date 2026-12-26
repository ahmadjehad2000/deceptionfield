package listener

import (
	"encoding/binary"
	"log"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// Packet (UDP) decoys. A host with several addresses must answer from the one
// that was asked: a socket bound to every address otherwise sends from the
// address the route picks, the client drops an answer from a stranger, and a
// firewall sees the decoy reaching out. Each datagram is read with the address
// it was sent to (IP_PKTINFO, IPV6_PKTINFO) and answered from that address.

// cmsgLayout is how this OS lays out a control message: its length field and
// alignment in bytes.
type cmsgLayout struct{ size, align int }

func (l cmsgLayout) up(n int) int { return (n + l.align - 1) &^ (l.align - 1) }

// data is where a message's data starts: after the length, level and type.
func (l cmsgLayout) data() int { return l.up(l.size + 8) }

func (l cmsgLayout) put(level, kind int, body []byte) []byte {
	out := make([]byte, l.data()+l.up(len(body)))
	total := uint64(l.data() + len(body))
	if l.size == 8 {
		binary.NativeEndian.PutUint64(out, total)
	} else {
		binary.NativeEndian.PutUint32(out, uint32(total))
	}
	binary.NativeEndian.PutUint32(out[l.size:], uint32(level))
	binary.NativeEndian.PutUint32(out[l.size+4:], uint32(kind))
	copy(out[l.data():], body)
	return out
}

// each calls f with every message in oob; it stops at a malformed one.
func (l cmsgLayout) each(oob []byte, f func(level, kind int, body []byte)) {
	for len(oob) >= l.data() {
		var total int
		if l.size == 8 {
			n := binary.NativeEndian.Uint64(oob)
			if n > uint64(len(oob)) {
				return
			}
			total = int(n)
		} else {
			total = int(binary.NativeEndian.Uint32(oob))
		}
		if total < l.data() || total > len(oob) {
			return
		}
		f(int(int32(binary.NativeEndian.Uint32(oob[l.size:]))), int(int32(binary.NativeEndian.Uint32(oob[l.size+4:]))),
			oob[l.data():total])
		oob = oob[min(l.up(total), len(oob)):]
	}
}

// asked is where a datagram was sent. to is the address in its header, from
// the address to answer from (another one when to is a broadcast address) and
// zone the interface, which a link-local answer needs.
type asked struct {
	to, from netip.Addr
	zone     uint32
}

func (a asked) valid() bool {
	return a.from.IsValid() && !a.from.IsUnspecified() && !a.from.IsMulticast() &&
		a.from != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

const (
	// packetFold is how long repeats from one address to one address of a
	// packet decoy are folded into the first: a sweep sends many requests, and
	// each would otherwise be an event. A sign-in or an attack not seen in that
	// time is recorded all the same.
	packetFold = 10 * time.Second
	// packetNews is how many such events one address may add in a packetFold.
	packetNews = 32
	// packetTries is how many sign-ins of one address are recorded in a
	// packetFold: a list of community strings or extensions is sent at once.
	packetTries = 1024
	// packetAnswers is how many datagrams one address is answered in a
	// packetFold. A sender's address can be forged, so an unlimited decoy could
	// be made to send its answers to a victim.
	packetAnswers = 64
	packetPeers   = 4096 // addresses remembered before all are forgotten
)

// packetPeer is what a packet decoy remembers of one sender for packetFold.
type packetPeer struct {
	since   time.Time
	answers int
	news    int
	tries   int
	missed  atomic.Int64 // sign-ins past packetTries
	told    bool
	seen    map[string]bool
}

// packetMemory folds repeats and bounds answers, per sender.
type packetMemory map[string]*packetPeer

func (m packetMemory) of(peer string, now time.Time) *packetPeer {
	p := m[peer]
	if p == nil || now.Sub(p.since) >= packetFold {
		if p == nil && len(m) >= packetPeers {
			clear(m)
		}
		p = &packetPeer{since: now, seen: map[string]bool{}}
		m[peer] = p
	}
	return p
}

// answer says whether another datagram of this sender may be answered.
func (p *packetPeer) answer() bool {
	p.answers++
	return p.answers <= packetAnswers
}

// record says whether d, sent to address to, is an event of its own: the
// first to that address, or a sign-in or attack not seen from this sender.
func (p *packetPeer) record(to string, d *wire.Detail) bool {
	fresh := func(key string, count *int, most int) bool {
		if p.seen[key] || *count >= most {
			return false
		}
		p.seen[key] = true
		*count++
		return true
	}
	first := !p.seen["to|"+to] // Not counted: a host has only so many addresses.
	p.seen["to|"+to] = true
	news := false
	if c := d.Credential; c != nil {
		key := "sign-in|" + to + "|" + c.Method + "|" + c.Username
		if c.PasswordDigest != nil {
			key += "|" + *c.PasswordDigest
		}
		if c.Password != nil {
			key += "|" + *c.Password
		}
		if news = fresh(key, &p.tries, packetTries); !news && !p.seen[key] {
			p.missed.Add(1)
		}
	}
	if s := d.Session; s != nil && s.Exploit != "" {
		news = fresh("exploit|"+to+"|"+s.Exploit, &p.news, packetNews) || news
	}
	return first || news
}

// splitFamilies: a decoy on every address has a socket for IPv4 and one for
// IPv6. Windows sends from the address it is told on an IPv4 socket, but on
// one that takes both families it refuses some of the host's own addresses
// (WSAEINVAL, WSAEADDRNOTAVAIL), and the answer would leave from another.
var splitFamilies = runtime.GOOS == "windows"

// packetSockets opens what a packet decoy listens on at address: one socket,
// or one for each family.
func packetSockets(open Opener, want Socket) ([]net.PacketConn, error) {
	host, port, err := net.SplitHostPort(want.Address)
	if err != nil {
		return nil, err
	}
	at := func(network, address string) (net.PacketConn, error) {
		s := want
		s.Network, s.Address = network, address
		return open.Packet(s)
	}
	if ip := net.ParseIP(host); !splitFamilies || ip == nil || !ip.IsUnspecified() {
		pc, err := at("udp", want.Address)
		if err != nil {
			return nil, err
		}
		return []net.PacketConn{pc}, nil
	}
	v4, err := at("udp4", net.JoinHostPort("0.0.0.0", port))
	if err != nil {
		return nil, err
	}
	_, port, _ = net.SplitHostPort(v4.LocalAddr().String()) // The one drawn, when port is 0.
	v6, err := at("udp6", net.JoinHostPort("::", port))
	if err != nil {
		// A host without IPv6 has only the one. On any other the port is taken,
		// and half a decoy must not pass for a whole one.
		if probe, no := net.ListenPacket("udp6", "[::]:0"); no == nil {
			probe.Close()
			v4.Close()
			return nil, err
		}
		return []net.PacketConn{v4}, nil
	}
	return []net.PacketConn{v4, v6}, nil
}

// packets serves a packet (UDP) protocol decoy on each of its sockets.
func (e *Engine) packets(s *server, proto protocol) {
	defer close(s.done)
	var each sync.WaitGroup
	for _, pc := range s.pcs {
		each.Go(func() { e.packetsOn(s, pc, proto) })
	}
	each.Wait()
}

// ttlTo is the TTL of the server a datagram was sent to.
func (s *server) ttlTo(e *Engine, local net.Addr) int { return e.whoAt(s.id, local).ttlFor(s.proto) }

// tooMany says how many sign-ins of one sender were not kept one by one.
func (e *Engine) tooMany(s *server, h hit, from *packetPeer, last *wire.Detail) {
	select {
	case <-s.done:
		return
	default:
	}
	stream := *last.Stream
	stream.Facts = facts("more_sign_ins", strconv.FormatInt(from.missed.Load(), 10))
	h.emitAt(time.Now(), nil, "connect", "accepted", &wire.Detail{V: detailV2, Stream: &stream})
}

// packetsOn reads each datagram of one socket within protoReadMax and answers
// it at most once, from the address it was sent to. A sender has one family,
// so each socket remembers its own.
func (e *Engine) packetsOn(s *server, pc net.PacketConn, proto protocol) {
	memory := packetMemory{}
	buf := make([]byte, 65536)
	oob := make([]byte, 256)
	for {
		n, addr, dst, err := readAsked(pc, buf, oob)
		if err != nil {
			if s.stopped(err) {
				return
			}
			continue
		}
		e.reachedMu.Lock()
		e.reached[s.id] = time.Now().UTC()
		e.reachedMu.Unlock()
		peer := peerIP(addr)
		now := time.Now()
		from := memory.of(peer, now)
		answered := from.answer()
		data := append([]byte(nil), buf[:n]...)
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("listener %s: packet handler panicked (%T); hit not recorded", s.id, r)
				}
			}()
			p := s.plan.Load()
			local := pc.LocalAddr()
			if dst.to.IsValid() {
				local = &net.UDPAddr{IP: dst.to.AsSlice()}
			}
			reply := func(b []byte) {
				if answered {
					writeFrom(pc, b, addr, dst, s.ttlTo(e, local))
				}
			}
			d := proto.packet(data, addr, reply, e.whoAt(s.id, local))
			if d == nil {
				return
			}
			to := ""
			if a, ok := local.(*net.UDPAddr); ok {
				to = ipString(a.IP)
				if d.Stream != nil {
					d.Stream.Local = to
				}
			}
			h := hit{e: e, p: p, peer: peer, local: e.decoys.local(local)}
			if from.record(to, d) {
				h.emitAt(now, nil, "connect", "accepted", d)
			}
			if d.Stream != nil && from.missed.Load() > 0 && !from.told { // The first of too many: how many, once they stop.
				from.told = true
				time.AfterFunc(packetFold, func() { e.tooMany(s, h, from, d) })
			}
		}()
	}
}

// readAsked reads one datagram and where it was sent; dst is not valid when
// the OS does not say.
func readAsked(pc net.PacketConn, buf, oob []byte) (n int, peer *net.UDPAddr, dst asked, err error) {
	c, ok := pc.(*net.UDPConn)
	if !ok {
		return 0, nil, asked{}, net.ErrClosed
	}
	n, oobn, _, peer, err := c.ReadMsgUDP(buf, oob)
	if err != nil {
		return 0, nil, asked{}, err
	}
	return n, peer, askedOf(oob[:oobn]), nil
}

// writeFrom answers peer from the address it asked. Where the OS refuses to
// send from it on the decoy's own socket, as some Windows versions do for some
// of the host's addresses, a socket bound to that address and port sends this
// one answer; Linux and macOS do not allow one beside the decoy's. Last comes
// the address the route picks, also when the one asked is not known.
func writeFrom(pc net.PacketConn, b []byte, peer *net.UDPAddr, dst asked, ttl int) {
	c, ok := pc.(*net.UDPConn)
	if !ok {
		return
	}
	if dst.valid() {
		if _, _, err := c.WriteMsgUDP(b, sourceControl(dst), peer); err == nil {
			return
		}
		if writeBound(c, b, peer, dst, ttl) == nil {
			return
		}
	}
	c.WriteToUDP(b, peer)
}

// writeBound sends b to peer from a socket of its own on the asked address and
// the decoy's port, with the decoy's TTL.
func writeBound(c *net.UDPConn, b []byte, peer *net.UDPAddr, dst asked, ttl int) error {
	network, from := "udp4", dst.from
	if from.Is6() {
		network = "udp6"
		if from.IsLinkLocalUnicast() {
			from = from.WithZone(strconv.FormatUint(uint64(dst.zone), 10))
		}
	}
	at := netip.AddrPortFrom(from, uint16(c.LocalAddr().(*net.UDPAddr).Port))
	own, err := System{}.Packet(Socket{Network: network, Address: at.String(), TTL: ttl})
	if err != nil {
		return err
	}
	defer own.Close()
	_, err = own.WriteTo(b, peer)
	return err
}
