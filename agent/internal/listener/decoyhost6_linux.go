//go:build linux

package listener

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// IPv6 decoy hosts. The agent adds the address as a /128 with
// IFA_F_NOPREFIXROUTE (which also tells its own addresses apart after a
// restart) and lets the kernel run duplicate address detection (RFC 4862):
// an address whose detection failed is given up as in use. The kernel answers
// neighbour solicitations for it. A raw ICMPv6 socket watches neighbour
// solicitations and advertisements, as the ARP socket does for IPv4: a
// solicitation for a decoy address is a contact; another node's
// advertisement of it, or its duplicate address check, takes the address
// back.

const (
	ifaFlags    = 8 // IFA_FLAGS
	ifaNoPrefix = 0x200
	ifaTent     = 0x40
	ifaDADFail  = 0x08
	icmp6Filter = 1 // ICMP6_FILTER
)

// The kernel calls, replaced in tests.
var (
	addresses6 = hostAddresses6
	change6    = changeAddress6
	iface6     = interfaceFor6
)

// kernelHasIPv6 says whether this kernel has IPv6 at all.
func kernelHasIPv6() bool {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return false
	}
	syscall.Close(fd)
	return true
}

// addr6 is one IPv6 address of the host as rtnetlink reports it.
type addr6 struct {
	index  int
	prefix int
	flags  uint32
}

// hostAddresses6 are the host's IPv6 addresses.
func hostAddresses6() map[string]addr6 {
	out := map[string]addr6{}
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETADDR, syscall.AF_INET6)
	if err != nil {
		return out
	}
	return parseAddrs6(rib)
}

// parseAddrs6 reads an RTM_GETADDR dump.
func parseAddrs6(rib []byte) map[string]addr6 {
	out := map[string]addr6{}
	msgs, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return out
	}
	for i := range msgs {
		if msgs[i].Header.Type != syscall.RTM_NEWADDR || len(msgs[i].Data) < syscall.SizeofIfAddrmsg {
			continue
		}
		head := msgs[i].Data
		a := addr6{prefix: int(head[1]), flags: uint32(head[2]), index: int(binary.NativeEndian.Uint32(head[4:8]))}
		attrs, err := syscall.ParseNetlinkRouteAttr(&msgs[i])
		if err != nil {
			continue
		}
		var ip string
		for _, attr := range attrs {
			switch attr.Attr.Type {
			case syscall.IFA_ADDRESS:
				if len(attr.Value) == 16 {
					ip = net.IP(attr.Value).String()
				}
			case ifaFlags:
				if len(attr.Value) == 4 {
					a.flags = binary.NativeEndian.Uint32(attr.Value)
				}
			}
		}
		if ip != "" {
			out[ip] = a
		}
	}
	return out
}

// interfaceFor6 is the up Ethernet interface with an IPv6 prefix (not
// link-local) that holds ip.
func interfaceFor6(ip net.IP) (net.Interface, bool) {
	ifaces, _ := net.Interfaces()
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 || len(ifi.HardwareAddr) != 6 {
			continue
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() == nil && !n.IP.IsLinkLocalUnicast() {
				if ones, _ := n.Mask.Size(); ones < 127 && n.Contains(ip) {
					return ifi, true
				}
			}
		}
	}
	return net.Interface{}, false
}

// openND opens the raw ICMPv6 socket that sees neighbour solicitations and
// advertisements; -1 when IPv6 is off or the socket is refused.
func openND() int {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMPV6)
	if err != nil {
		return -1
	}
	var filter syscall.ICMPv6Filter
	for i := range filter.Data {
		filter.Data[i] = 0xffffffff // block everything...
	}
	for _, t := range []int{ndSolicit, ndAdvert} {
		filter.Data[t>>5] &^= 1 << (uint(t) & 31) // ...but these
	}
	tv := syscall.NsecToTimeval(int64(250 * time.Millisecond))
	if syscall.SetsockoptICMPv6Filter(fd, syscall.IPPROTO_ICMPV6, icmp6Filter, &filter) != nil ||
		syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv) != nil {
		syscall.Close(fd)
		return -1
	}
	return fd
}

// read6 watches neighbour discovery until close.
func (d *decoyHosts) read6() {
	defer d.workers.Done()
	buf := make([]byte, 1500)
	for {
		select {
		case <-d.quit:
			return
		default:
		}
		n, from, err := syscall.Recvfrom(d.fd6, buf, 0)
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
		sa, ok := from.(*syscall.SockaddrInet6)
		if !ok {
			continue
		}
		m, valid := parseND(buf[:n], net.IP(append([]byte(nil), sa.Addr[:]...)))
		if !valid || (m.mac != nil && ownMAC(m.mac)) || own6(m.from) {
			continue
		}
		d.seen6(m)
	}
}

// own6 says whether ip is one of this host's addresses: what it sent itself.
func own6(ip net.IP) bool {
	_, ok := addresses6()[ip.String()]
	return ok
}

func (d *decoyHosts) seen6(m nd) {
	target := m.target.String()
	mac := "unknown"
	if m.mac != nil {
		mac = m.mac.String()
	}
	d.mu.Lock()
	c := d.held[target]
	if c == nil {
		d.mu.Unlock()
		return
	}
	switch {
	case m.kind == ndAdvert:
		d.release(target)
		d.problem[target] = "claimed by " + mac
		d.mu.Unlock()
		return
	case m.from.IsUnspecified(): // Another node's duplicate address check.
		d.release(target)
		d.problem[target] = "wanted by " + mac
		d.mu.Unlock()
		return
	}
	now := time.Now()
	key := m.from.String() + "|" + target
	if last, ok := d.folded[key]; ok && now.Sub(last) < d.e.timing.fold {
		d.mu.Unlock()
		return
	}
	if len(d.folded) > 4096 {
		d.folded = map[string]time.Time{}
	}
	d.folded[key] = now
	p := d.plan
	d.mu.Unlock()
	d.e.touch(d.id)
	detail := &wire.Detail{V: detailV2, Stream: &wire.StreamDetail{BytesIn: ndLen,
		Facts: map[string]string{"via": "ndp", "mac": mac}}}
	hit{e: d.e, p: p, peer: m.from.String(), local: target}.emitAt(now, nil, "probe", "seen", detail)
}

// claim6 adds the IPv6 decoy addresses of the plan that are free; the kernel
// runs duplicate address detection, which settle6 reads. Called with d.mu held.
func (d *decoyHosts) claim6(a string, ip net.IP, present map[string]addr6) {
	ifi, ok := iface6(ip)
	switch got, mine := present[ip.String()]; {
	case d.fd6 < 0:
		d.problem[a] = "IPv6 unavailable"
	case !ok:
		d.problem[a] = "off-subnet"
	case mine && got.prefix == 128 && got.flags&ifaNoPrefix != 0: // added by this agent before it last stopped
		if got.flags&(ifaTent|ifaDADFail) == 0 {
			d.held[a] = &claim{ip: ip, ifi: ifi}
		} else {
			d.dad[a] = &claim{ip: ip, ifi: ifi}
		}
	case mine:
		d.problem[a] = "is the host's"
	default:
		if err := change6(syscall.RTM_NEWADDR, ifi, ip); err != nil {
			d.problem[a] = "add failed"
			return
		}
		d.dad[a] = &claim{ip: ip, ifi: ifi}
	}
}

// settle6 moves addresses whose duplicate address detection finished to held,
// or gives them up as in use. Called with d.mu held.
func (d *decoyHosts) settle6() {
	if len(d.dad) == 0 {
		return
	}
	present := addresses6()
	for a, c := range d.dad {
		got, ok := present[c.ip.String()]
		switch {
		case !ok:
			delete(d.dad, a)
			d.problem[a] = "removed by someone else"
		case got.flags&ifaDADFail != 0:
			change6(syscall.RTM_DELADDR, c.ifi, c.ip)
			delete(d.dad, a)
			d.problem[a] = "in use"
		case got.flags&ifaTent == 0:
			delete(d.dad, a)
			d.held[a] = c
		}
	}
}

// changeAddress6 adds or removes ip/128 on ifi (IFA_F_NOPREFIXROUTE).
func changeAddress6(op uint16, ifi net.Interface, ip net.IP) error {
	return rtnetlink(op, addrBody6(op, ifi.Index, ip))
}

// addrBody6 is the ifaddrmsg and attributes of an IPv6 address change.
func addrBody6(op uint16, index int, ip net.IP) []byte {
	ne := binary.NativeEndian
	body := []byte{syscall.AF_INET6, 128, 0, 0}
	body = ne.AppendUint32(body, uint32(index))
	attr := func(kind uint16, value []byte) {
		body = ne.AppendUint16(body, uint16(syscall.SizeofRtAttr+len(value)))
		body = ne.AppendUint16(body, kind)
		body = append(body, value...)
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
	}
	attr(syscall.IFA_LOCAL, ip.To16())
	attr(syscall.IFA_ADDRESS, ip.To16())
	if op == syscall.RTM_NEWADDR {
		attr(ifaFlags, ne.AppendUint32(nil, ifaNoPrefix))
	}
	return body
}
