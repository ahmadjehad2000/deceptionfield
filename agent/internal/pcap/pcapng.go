package pcap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"time"
)

// pcapng block types.
const (
	blockSHB = 0x0A0D0D0A
	blockIDB = 0x00000001
	blockEPB = 0x00000006
	magic    = 0x1A2B3C4D
)

func pad4(n int) int { return (n + 3) &^ 3 }

func block(w *bytes.Buffer, kind uint32, body []byte) {
	total := uint32(12 + pad4(len(body)))
	binary.Write(w, binary.LittleEndian, kind)
	binary.Write(w, binary.LittleEndian, total)
	w.Write(body)
	w.Write(make([]byte, pad4(len(body))-len(body)))
	binary.Write(w, binary.LittleEndian, total)
}

// Write encodes packets as one pcapng section with one Ethernet interface,
// timestamps in microseconds.
func Write(packets []Packet, snaplen uint32) []byte {
	var out, body bytes.Buffer
	binary.Write(&body, binary.LittleEndian, uint32(magic))
	binary.Write(&body, binary.LittleEndian, uint16(1)) // Major.
	binary.Write(&body, binary.LittleEndian, uint16(0)) // Minor.
	binary.Write(&body, binary.LittleEndian, int64(-1)) // Section length unknown.
	block(&out, blockSHB, body.Bytes())
	body.Reset()
	binary.Write(&body, binary.LittleEndian, uint16(LinkEthernet))
	binary.Write(&body, binary.LittleEndian, uint16(0))
	binary.Write(&body, binary.LittleEndian, snaplen)
	block(&out, blockIDB, body.Bytes())
	for _, p := range packets {
		body.Reset()
		us := uint64(p.At.UnixMicro())
		binary.Write(&body, binary.LittleEndian, uint32(0)) // Interface 0.
		binary.Write(&body, binary.LittleEndian, uint32(us>>32))
		binary.Write(&body, binary.LittleEndian, uint32(us))
		binary.Write(&body, binary.LittleEndian, uint32(len(p.Data)))
		binary.Write(&body, binary.LittleEndian, uint32(p.Length))
		body.Write(p.Data)
		body.Write(make([]byte, pad4(len(p.Data))-len(p.Data)))
		block(&out, blockEPB, body.Bytes())
	}
	return out.Bytes()
}

// Link types of an interface whose frames Read turns into Ethernet ones: BSD
// loopback (a 4-byte address family first) and bare IP. Windows' pktmon
// records packets at more than one layer of the stack, so its etl2pcap output
// is not bound to Ethernet (CI-002).
const (
	linkNull = 0
	linkRaw  = 101
	linkIPv4 = 228
	linkIPv6 = 229
)

// iface is what Read keeps of an interface description block: its link type
// and how many timestamp ticks make a second (if_tsresol, 10^6 by default).
type iface struct {
	link uint16
	pow2 bool  // The resolution is 2^-exp seconds, else 10^-exp.
	exp  uint8 // The exponent.
}

// tsresol reads if_tsresol (option 9) from an interface description block's
// options; microseconds when it is absent.
func tsresol(options []byte) (pow2 bool, exp uint8) {
	exp = 6
	for len(options) >= 4 {
		code := binary.LittleEndian.Uint16(options)
		size := int(binary.LittleEndian.Uint16(options[2:]))
		if code == 0 || 4+size > len(options) {
			break
		}
		if code == 9 && size >= 1 {
			v := options[4]
			pow2, exp = v&0x80 != 0, v&0x7f
		}
		options = options[min(4+pad4(size), len(options)):]
	}
	return pow2, exp
}

// at is the time of ticks of this interface's resolution since the epoch.
func (i iface) at(ticks uint64) time.Time {
	var ns uint64
	switch {
	case i.pow2 && i.exp >= 64:
		ns = 0
	case i.pow2:
		whole, part := ticks>>i.exp, ticks&(1<<i.exp-1)
		hi, lo := bits.Mul64(part, uint64(time.Second)) // part/2^exp of a second, in nanoseconds.
		ns = whole*uint64(time.Second) + (lo>>i.exp | hi<<(64-i.exp))
	case i.exp <= 9:
		ns = ticks
		for e := i.exp; e < 9; e++ {
			ns *= 10
		}
	default:
		ns = ticks
		for e := i.exp; e > 9 && ns > 0; e-- {
			ns /= 10
		}
	}
	return time.Unix(0, int64(ns)).UTC()
}

// ethernet is frame as an Ethernet frame (with zero addresses) when its link
// type carries IP without one; ok is false for any other link type.
func ethernet(link uint16, frame []byte) ([]byte, bool) {
	var ip []byte
	switch link {
	case LinkEthernet:
		return frame, true
	case linkNull:
		if len(frame) < 4 {
			return nil, false
		}
		ip = frame[4:]
	case linkRaw, linkIPv4, linkIPv6:
		ip = frame
	default:
		return nil, false
	}
	if len(ip) == 0 {
		return nil, false
	}
	kind := uint16(etherIPv4)
	if ip[0]>>4 == 6 {
		kind = etherIPv6
	}
	out := make([]byte, 14, 14+len(ip))
	binary.BigEndian.PutUint16(out[12:], kind)
	return append(out, ip...), true
}

// Read decodes the IP packets of a little-endian pcapng stream, as pktmon
// etl2pcap and Write produce: enhanced packet blocks of Ethernet, loopback or
// bare-IP interfaces, each interface's timestamps read at its own resolution
// (if_tsresol). Packets of other link types and other blocks are skipped; a
// packet that is not Ethernet is given an Ethernet header, so every packet
// returned is an Ethernet frame.
func Read(r io.Reader) ([]Packet, error) {
	data, err := io.ReadAll(io.LimitReader(r, 1<<30))
	if err != nil {
		return nil, err
	}
	var out []Packet
	var ifaces []iface
	for at := 0; at+12 <= len(data); {
		kind := binary.LittleEndian.Uint32(data[at:])
		total := int(binary.LittleEndian.Uint32(data[at+4:]))
		if total < 12 || at+total > len(data) {
			return out, errors.New("pcap: truncated pcapng block")
		}
		body := data[at+8 : at+total-4]
		switch kind {
		case blockSHB:
			if len(body) < 4 || binary.LittleEndian.Uint32(body) != magic {
				return out, errors.New("pcap: not a little-endian pcapng section")
			}
			ifaces = ifaces[:0]
		case blockIDB:
			if len(body) >= 8 {
				i := iface{link: binary.LittleEndian.Uint16(body)}
				i.pow2, i.exp = tsresol(body[8:])
				ifaces = append(ifaces, i)
			}
		case blockEPB:
			if len(body) < 20 {
				break
			}
			n := int(binary.LittleEndian.Uint32(body))
			ticks := uint64(binary.LittleEndian.Uint32(body[4:]))<<32 | uint64(binary.LittleEndian.Uint32(body[8:]))
			capLen := int(binary.LittleEndian.Uint32(body[12:]))
			wireLen := int(binary.LittleEndian.Uint32(body[16:]))
			if n >= len(ifaces) || 20+capLen > len(body) {
				break
			}
			frame, ok := ethernet(ifaces[n].link, body[20:20+capLen])
			if !ok {
				break
			}
			if p, ok := NewPacket(ifaces[n].at(ticks), frame, wireLen+len(frame)-capLen); ok {
				out = append(out, p)
			}
		}
		at += total
	}
	return out, nil
}
