//go:build darwin

package listener

import (
	"net"
	"os"
	"os/exec"

	"github.com/deceptionfield/deceptionfield/agent/internal/pcap"
)

// Decoy hosts on macOS: addresses are aliases added with ifconfig (as root),
// ARP and neighbour discovery are read and sent through /dev/bpf. macOS checks
// an IPv6 alias for duplicates itself; an IPv4 one is probed first (RFC 5227).

func init() {
	if os.Geteuid() == 0 {
		hostedKinds[DecoyHostProtocol] = func(e *Engine, id string) hostedListener {
			return newPortableHosts(e, id, darwinAddrs{}, func(ifi net.Interface, deliver func([]byte)) (pcap.Neighbours, error) {
				return pcap.WatchNeighbours(ifi.Name, ifi.Index, deliver)
			}).run()
		}
		decoyHostsV6 = true
	}
}

const ifconfigPath = "/sbin/ifconfig"

type darwinAddrs struct{}

func (darwinAddrs) addresses() map[string]hostAddr {
	out := map[string]hostAddr{}
	raw, err := exec.Command(ifconfigPath, "-a").Output()
	if err != nil {
		return out
	}
	for ip, a := range parseIfconfig(string(raw)) {
		h := hostAddr{prefix: a.prefix, mine: a.mine, tentative: a.tentative, duplicate: a.duplicate}
		if ifi, err := net.InterfaceByName(a.iface); err == nil {
			h.index = ifi.Index
		}
		out[ip] = h
	}
	return out
}

func (darwinAddrs) add(ifi net.Interface, ip net.IP) error {
	if ip.To4() != nil {
		return exec.Command(ifconfigPath, ifi.Name, "alias", ip.String(), "netmask", "255.255.255.255").Run()
	}
	return exec.Command(ifconfigPath, ifi.Name, "inet6", ip.String(), "prefixlen", "128", "alias").Run()
}

func (darwinAddrs) remove(ifi net.Interface, ip net.IP) error {
	if ip.To4() != nil {
		return exec.Command(ifconfigPath, ifi.Name, "-alias", ip.String()).Run()
	}
	return exec.Command(ifconfigPath, ifi.Name, "inet6", ip.String(), "-alias").Run()
}

func (darwinAddrs) detects(v6 bool) bool { return v6 }
