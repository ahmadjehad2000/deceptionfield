//go:build windows

package listener

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"unsafe"

	"github.com/deceptionfield/deceptionfield/agent/internal/pcap"
)

// Decoy hosts on Windows: addresses are added through the IP Helper API as
// /32 or /128 entries that are never used as a source (SkipAsSource), which
// marks them as this agent's. Windows checks each for duplicates itself, for
// both families; ARP and neighbour discovery are read through Npcap when it
// is installed.

func init() {
	if elevated() {
		hostedKinds[DecoyHostProtocol] = func(e *Engine, id string) hostedListener {
			return newPortableHosts(e, id, windowsAddrs{}, func(ifi net.Interface, deliver func([]byte)) (pcap.Neighbours, error) {
				return pcap.WatchNeighbours(ifi.Name, ifi.Index, deliver)
			}).run()
		}
		decoyHostsV6 = true
	}
}

// elevated says whether the agent runs with an administrator's token (as the
// service does, as LocalSystem).
func elevated() bool {
	var tok syscall.Token
	self, err := syscall.GetCurrentProcess()
	if err != nil || syscall.OpenProcessToken(self, syscall.TOKEN_QUERY, &tok) != nil {
		return false
	}
	defer tok.Close()
	var elevation, n uint32
	const tokenElevation = 20
	err = syscall.GetTokenInformation(tok, tokenElevation, (*byte)(unsafe.Pointer(&elevation)), 4, &n)
	return err == nil && elevation != 0
}

var (
	iphlpapi          = syscall.NewLazyDLL("iphlpapi.dll")
	procInitRow       = iphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procCreateRow     = iphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procDeleteRow     = iphlpapi.NewProc("DeleteUnicastIpAddressEntry")
	procGetTable      = iphlpapi.NewProc("GetUnicastIpAddressTable")
	procFreeMibTable  = iphlpapi.NewProc("FreeMibTable")
	errAlreadyThere   = syscall.Errno(5010) // ERROR_OBJECT_ALREADY_EXISTS
	errNotFound       = syscall.Errno(1168) // ERROR_NOT_FOUND
	errUnicastAddress = errors.New("the IP Helper API refused the address")
)

// unicastRow is MIB_UNICASTIPADDRESS_ROW (80 bytes on every architecture).
type unicastRow struct {
	Address           [28]byte // SOCKADDR_INET
	_                 [4]byte
	LUID              uint64
	Index             uint32
	PrefixOrigin      uint32
	SuffixOrigin      uint32
	ValidLifetime     uint32
	PreferredLifetime uint32
	PrefixLength      uint8
	SkipAsSource      uint8
	_                 [2]byte
	DadState          uint32
	ScopeID           uint32
	Created           int64
}

var _ [80]byte = [unsafe.Sizeof(unicastRow{})]byte{}

const (
	afInet, afInet6   = 2, 23
	originManual      = 1 // IpPrefixOriginManual, IpSuffixOriginManual
	dadTentative      = 1 // IpDadStateTentative
	dadDuplicate      = 2 // IpDadStateDuplicate
	unicastTableAlign = 8 // NumEntries, then rows aligned to 8
)

func (r *unicastRow) ip() net.IP {
	switch binary.LittleEndian.Uint16(r.Address[:2]) {
	case afInet:
		return net.IP(append([]byte(nil), r.Address[4:8]...))
	case afInet6:
		return net.IP(append([]byte(nil), r.Address[8:24]...))
	}
	return nil
}

func (r *unicastRow) setIP(ip net.IP) {
	r.Address = [28]byte{}
	if v4 := ip.To4(); v4 != nil {
		binary.LittleEndian.PutUint16(r.Address[:2], afInet)
		copy(r.Address[4:8], v4)
		r.PrefixLength = 32
		return
	}
	binary.LittleEndian.PutUint16(r.Address[:2], afInet6)
	copy(r.Address[8:24], ip.To16())
	r.PrefixLength = 128
}

type windowsAddrs struct{}

func (windowsAddrs) addresses() map[string]hostAddr {
	out := map[string]hostAddr{}
	var table *byte
	if r, _, _ := procGetTable.Call(0 /* AF_UNSPEC */, uintptr(unsafe.Pointer(&table))); r != 0 || table == nil {
		return out
	}
	defer procFreeMibTable.Call(uintptr(unsafe.Pointer(table)))
	n := *(*uint32)(unsafe.Pointer(table))
	rows := unsafe.Slice((*unicastRow)(unsafe.Add(unsafe.Pointer(table), unicastTableAlign)), n)
	for i := range rows {
		r := &rows[i]
		ip := r.ip()
		if ip == nil {
			continue
		}
		full := (ip.To4() != nil && r.PrefixLength == 32) || (ip.To4() == nil && r.PrefixLength == 128)
		out[ipString(ip)] = hostAddr{index: int(r.Index), prefix: int(r.PrefixLength),
			mine:      full && r.SkipAsSource != 0 && r.PrefixOrigin == originManual,
			tentative: r.DadState == dadTentative, duplicate: r.DadState == dadDuplicate}
	}
	return out
}

func (windowsAddrs) add(ifi net.Interface, ip net.IP) error {
	var row unicastRow
	procInitRow.Call(uintptr(unsafe.Pointer(&row)))
	row.setIP(ip)
	row.Index = uint32(ifi.Index)
	row.PrefixOrigin, row.SuffixOrigin = originManual, originManual
	row.SkipAsSource = 1
	r, _, _ := procCreateRow.Call(uintptr(unsafe.Pointer(&row)))
	if r != 0 && syscall.Errno(r) != errAlreadyThere {
		return errUnicastAddress
	}
	return nil
}

func (windowsAddrs) remove(ifi net.Interface, ip net.IP) error {
	var row unicastRow
	procInitRow.Call(uintptr(unsafe.Pointer(&row)))
	row.setIP(ip)
	row.Index = uint32(ifi.Index)
	r, _, _ := procDeleteRow.Call(uintptr(unsafe.Pointer(&row)))
	if r != 0 && syscall.Errno(r) != errNotFound {
		return errUnicastAddress
	}
	return nil
}

func (windowsAddrs) detects(bool) bool { return true }
