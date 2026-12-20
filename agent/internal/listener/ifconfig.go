package listener

import (
	"math/bits"
	"net"
	"strconv"
	"strings"
)

// parseIfconfig reads the output of macOS's ifconfig -a: each address by
// interface name, with its prefix and duplicate address detection state. An
// alias added as a /32 or /128 on an interface other than loopback is taken
// as this agent's (the agent adds no other kind; macOS gives an Ethernet
// interface no such address of its own).
func parseIfconfig(out string) map[string]ifconfigAddr {
	addrs := map[string]ifconfigAddr{}
	var name string
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			name, _, _ = strings.Cut(line, ":")
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 || name == "" {
			continue
		}
		a := ifconfigAddr{iface: name}
		switch f[0] {
		case "inet":
			ip := net.ParseIP(f[1]).To4()
			if ip == nil {
				continue
			}
			for i := 2; i+1 < len(f); i++ {
				if f[i] == "netmask" {
					m, err := strconv.ParseUint(strings.TrimPrefix(f[i+1], "0x"), 16, 32)
					if err == nil {
						a.prefix = bits.OnesCount32(uint32(m))
					}
				}
			}
			a.mine = a.prefix == 32
			addrs[ip.String()] = a
		case "inet6":
			host, _, _ := strings.Cut(f[1], "%")
			ip := net.ParseIP(host)
			if ip == nil {
				continue
			}
			for i := 2; i < len(f); i++ {
				switch f[i] {
				case "prefixlen":
					if i+1 < len(f) {
						a.prefix, _ = strconv.Atoi(f[i+1])
					}
				case "tentative":
					a.tentative = true
				case "duplicated":
					a.duplicate = true
				}
			}
			a.mine = a.prefix == 128 && !ip.IsLinkLocalUnicast()
			addrs[ip.String()] = a
		}
	}
	for ip, a := range addrs {
		if strings.HasPrefix(a.iface, "lo") {
			a.mine = false
			addrs[ip] = a
		}
	}
	return addrs
}

type ifconfigAddr struct {
	iface     string
	prefix    int
	mine      bool
	tentative bool
	duplicate bool
}
