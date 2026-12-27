package listener

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The poison watch asks the LAN, now and then, for bait names that do not
// exist, over the three protocols Windows and macOS fall back to when DNS has
// no answer: LLMNR, NetBIOS name service and mDNS. Nothing legitimate answers
// for a name that is not its own. A poisoner (Responder, Inveigh) answers for
// every name, so that clients send it their sign-ins: its answer is the event.
// The watch only asks; it never connects to whoever answers.

// hostTiming paces the host listeners.
type hostTiming struct {
	poisonFirst  time.Duration // before the first round, plus up to as much again
	poisonEvery  time.Duration // between rounds, plus up to as much again
	poisonListen time.Duration // how long a round waits for answers
	probes       int           // ARP probes before claiming an address
	probeWait    time.Duration // after each probe
	fold         time.Duration // one probe event per peer and address within this
}

var defaultTiming = hostTiming{poisonFirst: 30 * time.Second, poisonEvery: 10 * time.Minute,
	poisonListen: 3 * time.Second, probes: 3, probeWait: time.Second, fold: 10 * time.Minute}

// Where the questions go: the LLMNR and mDNS groups, and the NetBIOS name
// service port on each interface's broadcast address.
var (
	llmnrGroup = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 252), Port: 5355}
	mdnsGroup  = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	nbnsPort   = 137
)

type poisonWatch struct {
	e  *Engine
	id string

	mu      sync.Mutex
	plan    *plan
	skipped []string // bait names the last round did not ask: they resolve in DNS or name this host

	planned chan struct{} // closed with the first plan: no round before it
	quit    chan struct{}
	done    chan struct{}

	// Overridden by tests: where each question goes, whether a name resolves.
	targets  func() (llmnr, mdns *net.UDPAddr, nbns []*net.UDPAddr)
	resolves func(name string) bool
	listenMC bool // also listen on the mDNS group for an answer sent there
}

func newPoisonWatch(e *Engine, id string) hostedListener {
	w := &poisonWatch{e: e, id: id, planned: make(chan struct{}), quit: make(chan struct{}), done: make(chan struct{}),
		targets: defaultTargets, resolves: resolvesInDNS, listenMC: true}
	if e.poisonTest != nil {
		e.poisonTest(w)
	}
	go w.run()
	return w
}

func (w *poisonWatch) apply(p *plan) wire.State {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.plan == nil && p != nil {
		close(w.planned)
	}
	w.plan = p
	st := wire.State{Ready: true, Actual: intPtr(p.revision)}
	if len(w.skipped) > 0 {
		st.Reason = trim("Not asked: "+strings.Join(w.skipped, ", "), 80)
	}
	return st
}

func (w *poisonWatch) close() {
	close(w.quit)
	<-w.done
}

func (w *poisonWatch) run() {
	defer close(w.done)
	select {
	case <-w.quit:
		return
	case <-w.planned:
	}
	wait := jitter(w.e.timing.poisonFirst)
	for {
		select {
		case <-w.quit:
			return
		case <-time.After(wait):
		}
		w.round()
		wait = jitter(w.e.timing.poisonEvery)
	}
}

// jitter is d plus a random part of d, so rounds are not on a beat a poisoner
// could learn and stay quiet for.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(d)))
	if err != nil {
		return d
	}
	return d + time.Duration(n.Int64())
}

// question is one query of a round, to match answers against.
type question struct {
	protocol string
	name     string
	id       uint16
	sent     int
}

func (w *poisonWatch) round() {
	w.mu.Lock()
	p := w.plan
	w.mu.Unlock()
	if p == nil {
		return
	}
	self, _ := os.Hostname()
	self, _, _ = strings.Cut(self, ".")
	var names, skipped []string
	for _, name := range p.listener.Names {
		if strings.EqualFold(name, self) || w.resolves(name) {
			skipped = append(skipped, name)
			continue
		}
		names = append(names, name)
	}
	w.mu.Lock()
	w.skipped = skipped
	w.mu.Unlock()
	if len(names) == 0 {
		return
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return
	}
	defer conn.Close()
	conns := []*net.UDPConn{conn}
	llmnr, mdns, nbns := w.targets()
	if w.listenMC && mdns != nil {
		// A poisoner may answer mDNS to the group rather than to the asker.
		if mc, err := net.ListenMulticastUDP("udp4", nil, mdns); err == nil {
			defer mc.Close()
			conns = append(conns, mc)
		}
	}
	start := time.Now()
	var asked []question
	for _, name := range names {
		if llmnr != nil {
			id := randID()
			q := dnsQuery(id, name, false)
			if _, err := conn.WriteToUDP(q, llmnr); err == nil {
				asked = append(asked, question{"llmnr", name, id, len(q)})
			}
		}
		if len(nbns) > 0 {
			id := randID()
			q := nbnsQuery(id, name)
			for _, to := range nbns {
				conn.WriteToUDP(q, to)
			}
			asked = append(asked, question{"nbns", name, id, len(q)})
		}
		if mdns != nil {
			q := dnsQuery(0, name+".local", true)
			if _, err := conn.WriteToUDP(q, mdns); err == nil {
				asked = append(asked, question{"mdns", name, 0, len(q)})
			}
		}
	}
	local := localFor(llmnr)
	deadline := start.Add(w.e.timing.poisonListen)
	seen := map[string]bool{}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, c := range conns {
		wg.Add(1)
		go func(c *net.UDPConn) {
			defer wg.Done()
			buf := make([]byte, 1500)
			for time.Now().Before(deadline) {
				select {
				case <-w.quit:
					return
				default:
				}
				next := time.Now().Add(200 * time.Millisecond)
				if next.After(deadline) {
					next = deadline
				}
				c.SetReadDeadline(next)
				n, from, err := c.ReadFromUDP(buf)
				if err != nil {
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() {
						continue
					}
					return
				}
				q, answer, ok := matchAnswer(asked, buf[:n])
				if !ok {
					continue
				}
				peer := ipString(from.IP)
				key := peer + "|" + q.protocol + "|" + q.name
				mu.Lock()
				dup := seen[key]
				seen[key] = true
				mu.Unlock()
				if dup {
					continue
				}
				w.e.touch(w.id)
				d := &wire.Detail{V: detailV2, Stream: &wire.StreamDetail{BytesIn: n, BytesOut: q.sent,
					DurationMS: int(min(time.Since(start).Milliseconds(), 3600000)), Local: local,
					Facts: map[string]string{"protocol": q.protocol, "name": q.name, "answer": answer}}}
				hit{e: w.e, p: p, peer: peer}.emit(nil, "query", "answered", d)
			}
		}(c)
	}
	wg.Wait()
}

// matchAnswer finds the question an answer is for, and the address it gives.
func matchAnswer(asked []question, b []byte) (question, string, bool) {
	if len(b) < 12 || b[2]&0x80 == 0 { // not a response
		return question{}, "", false
	}
	id := binary.BigEndian.Uint16(b)
	for _, q := range asked {
		switch q.protocol {
		case "llmnr":
			if id == q.id {
				if ip, ok := dnsAnswer(b, q.name); ok {
					return q, ip, true
				}
			}
		case "mdns":
			if ip, ok := dnsAnswer(b, q.name+".local"); ok {
				return q, ip, true
			}
		case "nbns":
			if id == q.id {
				if ip, ok := nbnsAnswer(b, q.name); ok {
					return q, ip, true
				}
			}
		}
	}
	return question{}, "", false
}

func randID() uint16 {
	var b [2]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:]) | 1 // never 0, which mDNS uses
}

// dnsQuery is an A question for name, as LLMNR and mDNS ask it; qu asks an
// mDNS responder to answer the asker directly (RFC 6762 5.4).
func dnsQuery(id uint16, name string, qu bool) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = append(b, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0) // flags 0, one question
	for _, label := range strings.Split(name, ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	class := uint16(1)
	if qu {
		class |= 0x8000
	}
	b = append(b, 0, 0, 1) // root, type A
	return binary.BigEndian.AppendUint16(b, class)
}

// dnsName reads a possibly compressed name at off; it returns the name and
// the offset after it where it was written (not where a pointer led).
func dnsName(b []byte, off int) (string, int, bool) {
	var labels []string
	end, jumps := -1, 0
	for {
		if off >= len(b) {
			return "", 0, false
		}
		n := int(b[off])
		switch {
		case n == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.Join(labels, "."), end, true
		case n&0xc0 == 0xc0:
			if off+1 >= len(b) || jumps > 16 {
				return "", 0, false
			}
			if end < 0 {
				end = off + 2
			}
			off, jumps = int(binary.BigEndian.Uint16(b[off:])&0x3fff), jumps+1
		case n&0xc0 != 0 || off+1+n > len(b):
			return "", 0, false
		default:
			labels = append(labels, string(b[off+1:off+1+n]))
			off += 1 + n
		}
	}
}

// dnsAnswer is the address of the first A record for name in a response.
func dnsAnswer(b []byte, name string) (string, bool) {
	qd, an := int(binary.BigEndian.Uint16(b[4:])), int(binary.BigEndian.Uint16(b[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, next, ok := dnsName(b, off)
		if !ok || next+4 > len(b) {
			return "", false
		}
		off = next + 4
	}
	for i := 0; i < an && i < 32; i++ {
		got, next, ok := dnsName(b, off)
		if !ok || next+10 > len(b) {
			return "", false
		}
		kind, size := binary.BigEndian.Uint16(b[next:]), int(binary.BigEndian.Uint16(b[next+8:]))
		data := next + 10
		if data+size > len(b) {
			return "", false
		}
		if kind == 1 && size == 4 && strings.EqualFold(got, name) {
			return net.IP(b[data : data+4]).String(), true
		}
		off = data + size
	}
	return "", false
}

// nbnsName is a NetBIOS name in first-level encoding: padded with spaces to
// 15 characters, a suffix byte (0x20, the file server service, which a
// client looking for a share asks for), each half-byte written as a letter.
func nbnsName(name string) []byte {
	raw := []byte(strings.ToUpper(name) + strings.Repeat(" ", 15-len(name)) + "\x20")
	out := []byte{32}
	for _, c := range raw {
		out = append(out, 'A'+c>>4, 'A'+c&0x0f)
	}
	return append(out, 0)
}

// nbnsQuery is a broadcast NB question for name.
func nbnsQuery(id uint16, name string) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = append(b, 0x01, 0x10, 0, 1, 0, 0, 0, 0, 0, 0) // query, recursion desired, broadcast
	b = append(b, nbnsName(name)...)
	return append(b, 0, 0x20, 0, 1) // type NB, class IN
}

// nbnsAnswer is the address a positive name query response gives for name.
func nbnsAnswer(b []byte, name string) (string, bool) {
	if binary.BigEndian.Uint16(b[6:]) == 0 || b[3]&0x0f != 0 { // no answer, or an error code
		return "", false
	}
	want := nbnsName(name)
	off := 12
	if len(b) < off+len(want) || string(b[off:off+len(want)]) != string(want) {
		return "", false
	}
	off += len(want)
	if off+10+6 > len(b) || binary.BigEndian.Uint16(b[off:]) != 0x20 {
		return "", false
	}
	if size := int(binary.BigEndian.Uint16(b[off+8:])); size < 6 {
		return "", false
	}
	return net.IP(b[off+12 : off+16]).String(), true
}

func defaultTargets() (*net.UDPAddr, *net.UDPAddr, []*net.UDPAddr) {
	var nbns []*net.UDPAddr
	ifaces, _ := net.Interfaces()
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 || ifi.Flags&net.FlagBroadcast == 0 {
			continue
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil || len(n.Mask) != net.IPv4len && len(n.Mask) != net.IPv6len {
				continue
			}
			ip, mask := n.IP.To4(), n.Mask[len(n.Mask)-4:]
			b := make(net.IP, 4)
			for i := range b {
				b[i] = ip[i] | ^mask[i]
			}
			nbns = append(nbns, &net.UDPAddr{IP: b, Port: nbnsPort})
		}
	}
	return llmnrGroup, mdnsGroup, nbns
}

// resolvesInDNS is whether name resolves through DNS (or the hosts file)
// alone. Go's own resolver is used so that the lookup itself never falls back
// to LLMNR or NetBIOS, which a poisoner would answer.
func resolvesInDNS(name string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := (&net.Resolver{PreferGo: true}).LookupHost(ctx, name)
	return err == nil && len(addrs) > 0
}

// localFor is this host's address on the way to to.
func localFor(to *net.UDPAddr) string {
	if to == nil {
		return ""
	}
	c, err := net.DialUDP("udp4", nil, to)
	if err != nil {
		return ""
	}
	defer c.Close()
	return ipString(c.LocalAddr().(*net.UDPAddr).IP)
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
