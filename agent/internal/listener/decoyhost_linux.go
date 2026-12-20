//go:build linux

package listener

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// Decoy hosts: private addresses, on a subnet this host is on, that no real
// device has. The agent claims each only after asking the LAN whether anyone
// has it (RFC 5227), adds it to the interface as a /32 so its listeners answer
// there too, and tells the LAN where it is. It gives an address up at once if
// another device claims or asks for it, and removes it when the plan drops it
// or the agent stops. Whoever asks the LAN for a decoy address, or connects to
// it, is looking for hosts that no one told it about.

func init() {
	// Adding an address and reading raw ARP need root (CAP_NET_ADMIN, CAP_NET_RAW).
	if os.Geteuid() == 0 {
		hostedKinds[DecoyHostProtocol] = newDecoyHosts
		decoyHostsV6 = kernelHasIPv6()
	}
}

const (
	ethPArp = 0x0806
	// labelSuffix marks the addresses this agent added (ip address shows
	// eth0:df), so it can take them back after a crash.
	labelSuffix   = ":df"
	packetOutgoin = 4 // PACKET_OUTGOING
)

type claim struct {
	ip  net.IP
	ifi net.Interface
}

type decoyHosts struct {
	e  *Engine
	id string

	mu      sync.Mutex
	plan    *plan
	want    []string
	held    map[string]*claim
	problem map[string]string // why an address is not held
	probing map[string]string // an address being probed: "" or the MAC that answered for it
	// A state's reason is at most 80 characters, so a problem is short; only a
	// conflict names the other device's MAC.
	folded map[string]time.Time // peer|address: when its last contact was reported
	err    string               // why the agent cannot serve decoy hosts at all

	fd      int
	fd6     int               // the neighbour discovery socket; -1 without IPv6
	dad     map[string]*claim // IPv6 addresses added, waiting for duplicate address detection
	wake    chan struct{}
	quit    chan struct{}
	workers sync.WaitGroup
}

func newDecoyHosts(e *Engine, id string) hostedListener {
	d := &decoyHosts{e: e, id: id, held: map[string]*claim{}, problem: map[string]string{},
		probing: map[string]string{}, folded: map[string]time.Time{}, fd: -1, fd6: -1, dad: map[string]*claim{},
		wake: make(chan struct{}, 1), quit: make(chan struct{})}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(htons(ethPArp)))
	if err == nil {
		err = syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(ethPArp)})
		if err == nil {
			tv := syscall.NsecToTimeval(int64(250 * time.Millisecond))
			err = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
		}
		if err != nil {
			syscall.Close(fd)
		}
	}
	if err != nil {
		d.err = "Raw ARP socket unavailable"
		return d
	}
	d.fd = fd
	d.fd6 = openND()
	d.workers.Add(2)
	go d.read()
	go d.work()
	if d.fd6 >= 0 {
		d.workers.Add(1)
		go d.read6()
	}
	return d
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func (d *decoyHosts) apply(p *plan) wire.State {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err != "" {
		return wire.State{Reason: d.err}
	}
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
	if len(problems) > 0 {
		st.Reason = trim(strings.Join(problems, "; "), 80)
	} else if pending > 0 {
		st.Reason = "Claiming addresses"
	}
	return st
}

func (d *decoyHosts) close() {
	if d.fd < 0 {
		return
	}
	close(d.quit)
	d.workers.Wait()
	syscall.Close(d.fd)
	if d.fd6 >= 0 {
		syscall.Close(d.fd6)
	}
}

// work claims and releases addresses as the plan says, until close.
func (d *decoyHosts) work() {
	defer d.workers.Done()
	for {
		select {
		case <-d.quit:
			d.mu.Lock()
			for a := range d.held {
				d.release(a)
			}
			for a, c := range d.dad {
				change6(syscall.RTM_DELADDR, c.ifi, c.ip)
				delete(d.dad, a)
			}
			d.mu.Unlock()
			return
		case <-d.wake:
		case <-time.After(d.pace()):
		}
		d.sync()
	}
}

func (d *decoyHosts) sync() {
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
	for a := range d.problem {
		if !wanted[a] {
			delete(d.problem, a)
		}
	}
	for a, c := range d.dad {
		if !wanted[a] {
			change6(syscall.RTM_DELADDR, c.ifi, c.ip)
			delete(d.dad, a)
		}
	}
	d.settle6()
	var candidates []*claim
	present := hostAddresses()
	var present6 map[string]addr6
	for _, a := range d.want {
		if d.held[a] != nil || d.problem[a] != "" || d.dad[a] != nil {
			continue
		}
		if ip6 := net.ParseIP(a); ip6 != nil && ip6.To4() == nil {
			if present6 == nil {
				present6 = addresses6()
			}
			d.claim6(a, ip6, present6)
			continue
		}
		ip := net.ParseIP(a).To4()
		ifi, ok := interfaceFor(ip)
		switch label, mine := present[a]; {
		case ip == nil || !ok:
			d.problem[a] = "off-subnet"
		case mine && strings.HasSuffix(label, labelSuffix):
			d.held[a] = &claim{ip: ip, ifi: ifi} // added by this agent before it last stopped
		case mine:
			d.problem[a] = "is the host's"
		default:
			candidates = append(candidates, &claim{ip: ip, ifi: ifi})
			d.probing[a] = ""
		}
	}
	d.publish()
	d.mu.Unlock()
	if len(candidates) == 0 {
		return
	}
	// RFC 5227: probe, wait for anyone who has the address to say so.
	for i := 0; i < d.e.timing.probes; i++ {
		for _, c := range candidates {
			d.send(c.ifi, probe(c.ifi.HardwareAddr, c.ip))
		}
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
		if err := changeAddress(syscall.RTM_NEWADDR, c.ifi, c.ip); err != nil {
			d.problem[a] = "add failed"
			continue
		}
		d.held[a] = c
		for i := 0; i < 2; i++ {
			d.send(c.ifi, announcement(c.ifi.HardwareAddr, c.ip))
		}
	}
	d.publish()
}

// pace is how long the worker waits between passes: shorter while the kernel
// runs duplicate address detection on an IPv6 claim.
func (d *decoyHosts) pace() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.dad) > 0 {
		return 300 * time.Millisecond
	}
	return 5 * time.Second
}

// release removes an address this agent holds. Called with d.mu held.
func (d *decoyHosts) release(a string) {
	if c := d.held[a]; c != nil {
		if c.ip.To4() == nil {
			change6(syscall.RTM_DELADDR, c.ifi, c.ip)
		} else {
			changeAddress(syscall.RTM_DELADDR, c.ifi, c.ip)
		}
		delete(d.held, a)
	}
	d.publish()
}

// publish tells the engine which addresses are held. Called with d.mu held.
func (d *decoyHosts) publish() {
	set := map[string]bool{}
	for a := range d.held {
		set[a] = true
	}
	d.e.decoys.put(d.id, set)
}

func (d *decoyHosts) send(ifi net.Interface, a arpPacket) {
	to := &syscall.SockaddrLinklayer{Protocol: htons(ethPArp), Ifindex: ifi.Index, Halen: 6}
	copy(to.Addr[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	syscall.Sendto(d.fd, a.bytes(), 0, to)
}

// read watches every ARP packet on the host's interfaces until close.
func (d *decoyHosts) read() {
	defer d.workers.Done()
	buf := make([]byte, 1500)
	for {
		select {
		case <-d.quit:
			return
		default:
		}
		n, from, err := syscall.Recvfrom(d.fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
				continue
			}
			select {
			case <-d.quit:
				return
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		ll, ok := from.(*syscall.SockaddrLinklayer)
		a, valid := parseARP(buf[:n])
		if !ok || !valid || ll.Pkttype == packetOutgoin || ownMAC(a.senderHW) {
			continue
		}
		d.seen(a)
	}
}

func (d *decoyHosts) seen(a arpPacket) {
	d.mu.Lock()
	for addr := range d.probing {
		if r := arpSeen(a, net.ParseIP(addr)); r == "conflict" || r == "wanted" {
			d.probing[addr] = a.senderHW.String()
		}
	}
	var contacts []string
	now := time.Now()
	for addr, c := range d.held {
		switch arpSeen(a, c.ip) {
		case "conflict":
			d.release(addr)
			d.problem[addr] = "claimed by " + a.senderHW.String()
		case "wanted":
			// Another device is about to take it (a DHCP lease): give it up.
			d.release(addr)
			d.problem[addr] = "wanted by " + a.senderHW.String()
		case "contact":
			key := a.senderIP.String() + "|" + addr
			if last, ok := d.folded[key]; ok && now.Sub(last) < d.e.timing.fold {
				continue
			}
			if len(d.folded) > 4096 {
				d.folded = map[string]time.Time{}
			}
			d.folded[key] = now
			contacts = append(contacts, addr)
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

// interfaceFor is the up Ethernet interface with a subnet that holds ip.
func interfaceFor(ip net.IP) (net.Interface, bool) {
	if ip == nil {
		return net.Interface{}, false
	}
	ifaces, _ := net.Interfaces()
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 || len(ifi.HardwareAddr) != 6 {
			continue
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				if ones, _ := n.Mask.Size(); ones < 31 && n.Contains(ip) {
					return ifi, true
				}
			}
		}
	}
	return net.Interface{}, false
}

// hostAddresses are the host's IPv4 addresses with their labels.
func hostAddresses() map[string]string {
	out := map[string]string{}
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETADDR, syscall.AF_INET)
	if err != nil {
		return out
	}
	msgs, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return out
	}
	for i := range msgs {
		if msgs[i].Header.Type != syscall.RTM_NEWADDR {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&msgs[i])
		if err != nil {
			continue
		}
		var ip, label string
		for _, a := range attrs {
			switch a.Attr.Type {
			case syscall.IFA_LOCAL:
				if len(a.Value) == 4 {
					ip = net.IP(a.Value).String()
				}
			case syscall.IFA_LABEL:
				label = strings.TrimRight(string(a.Value), "\x00")
			}
		}
		if ip != "" {
			out[ip] = label
		}
	}
	return out
}

// changeAddress adds (RTM_NEWADDR) or removes (RTM_DELADDR) ip/32 on ifi
// through rtnetlink.
func changeAddress(op uint16, ifi net.Interface, ip net.IP) error {
	ne := binary.NativeEndian
	body := []byte{syscall.AF_INET, 32, 0, 0} // family, prefix length, flags, scope universe
	body = ne.AppendUint32(body, uint32(ifi.Index))
	attr := func(kind uint16, value []byte) {
		size := syscall.SizeofRtAttr + len(value)
		body = ne.AppendUint16(body, uint16(size))
		body = ne.AppendUint16(body, kind)
		body = append(body, value...)
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
	}
	attr(syscall.IFA_LOCAL, ip.To4())
	attr(syscall.IFA_ADDRESS, ip.To4())
	if label := ifi.Name + labelSuffix; op == syscall.RTM_NEWADDR && len(label) < syscall.IFNAMSIZ {
		attr(syscall.IFA_LABEL, append([]byte(label), 0))
	}
	return rtnetlink(op, body)
}

// rtnetlink sends one address change and reads the kernel's answer.
func rtnetlink(op uint16, body []byte) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	tv := syscall.NsecToTimeval(int64(2 * time.Second))
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	ne := binary.NativeEndian
	flags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK)
	if op == syscall.RTM_NEWADDR {
		flags |= syscall.NLM_F_CREATE | syscall.NLM_F_EXCL
	}
	msg := ne.AppendUint32(nil, uint32(syscall.NLMSG_HDRLEN+len(body)))
	msg = ne.AppendUint16(msg, op)
	msg = ne.AppendUint16(msg, flags)
	msg = ne.AppendUint32(msg, 1) // sequence
	msg = ne.AppendUint32(msg, 0) // to the kernel
	msg = append(msg, body...)
	if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	n, _, err := syscall.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	msgs, err := syscall.ParseNetlinkMessage(buf[:n])
	if err != nil {
		return err
	}
	for _, m := range msgs {
		if m.Header.Type == syscall.NLMSG_ERROR && len(m.Data) >= 4 {
			if code := int32(ne.Uint32(m.Data)); code != 0 {
				return syscall.Errno(-code)
			}
			return nil
		}
	}
	return errors.New("no answer from rtnetlink")
}
