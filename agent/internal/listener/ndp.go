package listener

import "net"

// Neighbour discovery (RFC 4861) messages, as the decoy hosts read them.
const (
	ndSolicit = 135
	ndAdvert  = 136
	ndLen     = 32 // bytes of a solicitation with its link-layer option
)

// nd is one neighbour discovery message: its type, sender, target and the
// sender's MAC when the message names it.
type nd struct {
	kind   int
	from   net.IP
	target net.IP
	mac    net.HardwareAddr
}

func parseND(data []byte, from net.IP) (nd, bool) {
	if len(data) < 24 || (data[0] != ndSolicit && data[0] != ndAdvert) || data[1] != 0 {
		return nd{}, false
	}
	m := nd{kind: int(data[0]), from: from, target: net.IP(append([]byte(nil), data[8:24]...))}
	for opts := data[24:]; len(opts) >= 8; {
		size := int(opts[1]) * 8
		if size == 0 || size > len(opts) {
			break
		}
		if (opts[0] == 1 || opts[0] == 2) && size >= 8 { // source or target link-layer address
			m.mac = net.HardwareAddr(append([]byte(nil), opts[2:8]...))
		}
		opts = opts[size:]
	}
	return m, true
}

// ownMAC says whether mac is one of this host's interfaces: a frame it sent.
func ownMAC(mac net.HardwareAddr) bool {
	ifaces, _ := net.Interfaces()
	for _, ifi := range ifaces {
		if len(ifi.HardwareAddr) == len(mac) && ifi.HardwareAddr.String() == mac.String() {
			return true
		}
	}
	return false
}
