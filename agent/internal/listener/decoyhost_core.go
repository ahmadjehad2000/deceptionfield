package listener

import (
	"net"
	"strings"
	"sync"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/pcap"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// Decoy hosts on Windows and macOS (Linux has its own, in decoyhost_linux.go,
// on netlink and raw sockets). The agent adds each address through the OS
// (addrOS) as a /32 or /128, and watches ARP and neighbour discovery on the
// interface through the packet capture (pcap.WatchNeighbours: BPF on macOS,
// Npcap on Windows). An address is claimed only once no one else has it: the
// OS's own duplicate address detection where it runs one (Windows for both
// families, macOS for IPv6), RFC 5227 probes sent through the watch otherwise
// (IPv4 on macOS). Without a watch (Windows without Npcap) the addresses are
// still claimed and connections to them seen; only who asks for them is not.

// hostAddr is one address of the host as the OS reports it.
type hostAddr struct {
	index     int
	prefix    int
	mine      bool // a /32 or /128 marked as this agent's
	tentative bool // the OS's duplicate address detection is running
	duplicate bool // and found another device with it
}

// addrOS is the OS's address table.
type addrOS interface {
	addresses() map[string]hostAddr
	add(ifi net.Interface, ip net.IP) error
	remove(ifi net.Interface, ip net.IP) error
	// detects says whether the OS checks an address of the family for
	// duplicates itself when it is added.
	detects(v6 bool) bool
}

type hostClaim struct {
	ip  net.IP
	ifi net.Interface
}

type portableHosts struct {
	e     *Engine
	id    string
	os    addrOS
	watch func(ifi net.Interface, deliver func([]byte)) (pcap.Neighbours, error)
	lan   func(ip net.IP) (net.Interface, bool) // lanInterface; tests replace it

	mu        sync.Mutex
	plan      *plan
	want      []string
	held      map[string]*hostClaim
	dad       map[string]*hostClaim // added, waiting for the OS's duplicate address detection
	problem   map[string]string
	probing   map[string]string // an IPv4 address being probed: "" or the MAC that answered for it
	folded    map[string]time.Time
	watches   map[int]pcap.Neighbours
	unwatched string // why who asks for the addresses is not seen
	wake      chan struct{}
	quit      chan struct{}
	workers   sync.WaitGroup
}

func newPortableHosts(e *Engine, id string, os addrOS,
	watch func(ifi net.Interface, deliver func([]byte)) (pcap.Neighbours, error)) *portableHosts {
	return &portableHosts{e: e, id: id, os: os, watch: watch, lan: lanInterface, held: map[string]*hostClaim{}, dad: map[string]*hostClaim{},
		problem: map[string]string{}, probing: map[string]string{}, folded: map[string]time.Time{},
		watches: map[int]pcap.Neighbours{}, wake: make(chan struct{}, 1), quit: make(chan struct{})}
}

// run starts claiming; close stops it.
func (d *portableHosts) run() *portableHosts {
	d.workers.Add(1)
	go d.work()
	return d
}

func (d *portableHosts) apply(p *plan) wire.State {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.plan, d.want = p, append([]string(nil), p.listener.Addresses...)
	select {
	case d.wake <- struct{}{}:
	default:
	}
	held, pending := 0, 0
	var problems []string
	for _, a := range d.want {
		switch {
		case d.held[a] != nil:
			held++
		case d.problem[a] != "":
			problems = append(problems, a+" "+d.problem[a])
		default:
			pending++
		}
	}
	st := wire.State{Ready: held > 0}
	if held > 0 {
		st.Actual = intPtr(p.revision)
	}
	switch {
	case len(problems) > 0:
		st.Reason = trim(strings.Join(problems, "; "), 80)
	case pending > 0:
		st.Reason = "Claiming addresses"
	case d.unwatched != "":
		st.Reason = trim(d.unwatched, 80)
	}
	return st
}

func (d *portableHosts) close() {
	close(d.quit)
	d.workers.Wait()
}

func (d *portableHosts) work() {
	defer d.workers.Done()
	for {
		pace := 5 * time.Second
		d.mu.Lock()
		if len(d.dad) > 0 {
			pace = 300 * time.Millisecond
		}
		d.mu.Unlock()
		select {
		case <-d.quit:
			d.mu.Lock()
			for a := range d.held {
				d.release(a)
			}
			for a, c := range d.dad {
				d.os.remove(c.ifi, c.ip)
				delete(d.dad, a)
			}
			for i, w := range d.watches {
				w.Close()
				delete(d.watches, i)
			}
			d.mu.Unlock()
			return
		case <-d.wake:
		case <-time.After(pace):
		}
		d.sync()
	}
}

// watching opens the neighbour watch on ifi if it is not open. Called with
// d.mu held.
func (d *portableHosts) watching(ifi net.Interface) pcap.Neighbours {
	if w := d.watches[ifi.Index]; w != nil {
		return w
	}
	w, err := d.watch(ifi, d.frame)
	if err != nil {
		d.unwatched = "Who asks for the addresses is not seen: " + err.Error()
		return nil
	}
	d.watches[ifi.Index] = w
	return w
}

// sync claims and releases addresses as the plan says.
func (d *portableHosts) sync() {
	d.mu.Lock()
	wanted := map[string]bool{}
	for _, a := range d.want {
		wanted[a] = true
	}
	for a := range d.held {
		if !wanted[a] {
			d.release(a)
		}
	}
	for a, c := range d.dad {
		if !wanted[a] {
			d.os.remove(c.ifi, c.ip)
			delete(d.dad, a)
		}
	}
	for a := range d.problem {
		if !wanted[a] {
			delete(d.problem, a)
		}
	}
	present := d.os.addresses()
	for a, c := range d.dad {
		got, ok := present[c.ip.String()]
		switch {
		case !ok:
			delete(d.dad, a)
			d.problem[a] = "removed by someone else"
		case got.duplicate:
			d.os.remove(c.ifi, c.ip)
			delete(d.dad, a)
			d.problem[a] = "in use"
		case !got.tentative:
			delete(d.dad, a)
			d.hold(a, c)
		}
	}
	var candidates []*hostClaim
	for _, a := range d.want {
		if d.held[a] != nil || d.dad[a] != nil || d.problem[a] != "" {
			continue
		}
		ip := net.ParseIP(a)
		ifi, ok := d.lan(ip)
		if !ok {
			d.problem[a] = "off-subnet"
			continue
		}
		v6 := ip.To4() == nil
		if !v6 {
			ip = ip.To4()
		}
		c := &hostClaim{ip: ip, ifi: ifi}
		w := d.watching(ifi)
		got, there := present[ip.String()]
		switch {
		case there && got.mine && got.tentative:
			d.dad[a] = c // added by this agent before it last stopped
		case there && got.mine && !got.duplicate:
			d.hold(a, c)
		case there:
			d.problem[a] = "is the host's"
		case d.os.detects(v6):
			if err := d.os.add(ifi, ip); err != nil {
				d.problem[a] = "add failed"
				continue
			}
			d.dad[a] = c
		case w == nil:
			d.problem[a] = "cannot be checked"
		default:
			candidates = append(candidates, c)
			d.probing[a] = ""
		}
	}
	d.publish()
	d.mu.Unlock()
	if len(candidates) == 0 {
		return
	}
	for i := 0; i < d.e.timing.probes; i++ {
		d.mu.Lock()
		for _, c := range candidates {
			if w := d.watches[c.ifi.Index]; w != nil {
				w.Send(arpFrame(probe(c.ifi.HardwareAddr, c.ip)))
			}
		}
		d.mu.Unlock()
		select {
		case <-d.quit:
			return
		case <-time.After(d.e.timing.probeWait):
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range candidates {
		a := c.ip.String()
		answered := d.probing[a]
		delete(d.probing, a)
		if !wanted[a] {
			continue
		}
		if answered != "" {
			d.problem[a] = "in use"
			continue
		}
		if err := d.os.add(c.ifi, c.ip); err != nil {
			d.problem[a] = "add failed"
			continue
		}
		d.hold(a, c)
	}
	d.publish()
}

// hold takes a as claimed and tells the LAN where an IPv4 one is. Called
// with d.mu held.
func (d *portableHosts) hold(a string, c *hostClaim) {
	d.held[a] = c
	if w := d.watches[c.ifi.Index]; w != nil && c.ip.To4() != nil {
		for i := 0; i < 2; i++ {
			w.Send(arpFrame(announcement(c.ifi.HardwareAddr, c.ip)))
		}
	}
}

func (d *portableHosts) release(a string) {
	if c := d.held[a]; c != nil {
		d.os.remove(c.ifi, c.ip)
		delete(d.held, a)
	}
	d.publish()
}

func (d *portableHosts) publish() {
	set := map[string]bool{}
	for a := range d.held {
		set[a] = true
	}
	d.e.decoys.put(d.id, set)
}

// arpFrame is a broadcast Ethernet frame carrying a.
func arpFrame(a arpPacket) []byte {
	f := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	f = append(f, a.senderHW[:6]...)
	f = append(f, 0x08, 0x06)
	return append(f, a.bytes()...)
}

// frame reads one frame from a neighbour watch.
func (d *portableHosts) frame(f []byte) {
	if len(f) < 14 || ownMAC(net.HardwareAddr(f[6:12])) {
		return
	}
	switch uint16(f[12])<<8 | uint16(f[13]) {
	case 0x0806:
		if a, ok := parseARP(f[14:]); ok {
			d.seenARP(a)
		}
	case 0x86dd:
		if len(f) < 54 || f[20] != 58 {
			return
		}
		from := net.IP(append([]byte(nil), f[22:38]...))
		if m, ok := parseND(f[54:], from); ok {
			if m.mac == nil && !from.IsUnspecified() {
				m.mac = net.HardwareAddr(append([]byte(nil), f[6:12]...))
			}
			d.seenND(m)
		}
	}
}

func (d *portableHosts) seenARP(a arpPacket) {
	d.mu.Lock()
	for addr := range d.probing {
		if r := arpSeen(a, net.ParseIP(addr)); r == "conflict" || r == "wanted" {
			d.probing[addr] = a.senderHW.String()
		}
	}
	now := time.Now()
	var contacts []string
	for addr, c := range d.held {
		if c.ip.To4() == nil {
			continue
		}
		switch arpSeen(a, c.ip) {
		case "conflict":
			d.release(addr)
			d.problem[addr] = "claimed by " + a.senderHW.String()
		case "wanted":
			d.release(addr)
			d.problem[addr] = "wanted by " + a.senderHW.String()
		case "contact":
			if d.fold(a.senderIP.String()+"|"+addr, now) {
				contacts = append(contacts, addr)
			}
		}
	}
	p := d.plan
	d.mu.Unlock()
	for _, addr := range contacts {
		d.e.touch(d.id)
		detail := &wire.Detail{V: detailV2, Stream: &wire.StreamDetail{BytesIn: arpLen,
			Facts: map[string]string{"via": "arp", "mac": a.senderHW.String()}}}
		hit{e: d.e, p: p, peer: ipString(a.senderIP), local: addr}.emitAt(now, nil, "probe", "seen", detail)
	}
}

func (d *portableHosts) seenND(m nd) {
	target := m.target.String()
	mac := "unknown"
	if m.mac != nil {
		mac = m.mac.String()
	}
	now := time.Now()
	d.mu.Lock()
	if d.held[target] == nil {
		d.mu.Unlock()
		return
	}
	switch {
	case m.kind == ndAdvert:
		d.release(target)
		d.problem[target] = "claimed by " + mac
		d.mu.Unlock()
		return
	case m.from.IsUnspecified():
		d.release(target)
		d.problem[target] = "wanted by " + mac
		d.mu.Unlock()
		return
	}
	fresh := d.fold(m.from.String()+"|"+target, now)
	p := d.plan
	d.mu.Unlock()
	if !fresh {
		return
	}
	d.e.touch(d.id)
	detail := &wire.Detail{V: detailV2, Stream: &wire.StreamDetail{BytesIn: ndLen,
		Facts: map[string]string{"via": "ndp", "mac": mac}}}
	hit{e: d.e, p: p, peer: m.from.String(), local: target}.emitAt(now, nil, "probe", "seen", detail)
}

// fold says whether a contact under key is news. Called with d.mu held.
func (d *portableHosts) fold(key string, now time.Time) bool {
	if last, ok := d.folded[key]; ok && now.Sub(last) < d.e.timing.fold {
		return false
	}
	if len(d.folded) > 4096 {
		d.folded = map[string]time.Time{}
	}
	d.folded[key] = now
	return true
}

// lanInterface is the up Ethernet interface with a subnet (not a host route,
// not IPv6 link-local) that holds ip.
func lanInterface(ip net.IP) (net.Interface, bool) {
	if ip == nil {
		return net.Interface{}, false
	}
	v6 := ip.To4() == nil
	ifaces, _ := net.Interfaces()
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 || len(ifi.HardwareAddr) != 6 {
			continue
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || (n.IP.To4() == nil) != v6 || n.IP.IsLinkLocalUnicast() {
				continue
			}
			ones, bits := n.Mask.Size()
			if ones < bits-1 && n.Contains(ip) {
				return ifi, true
			}
		}
	}
	return net.Interface{}, false
}
