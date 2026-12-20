package pcap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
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

// Read decodes the Ethernet packets of a little-endian pcapng stream, as
// pktmon etl2pcap and Write produce: enhanced packet blocks of interfaces
// whose link type is Ethernet, with microsecond timestamps (the default
// resolution). Other blocks are skipped.
func Read(r io.Reader) ([]Packet, error) {
	data, err := io.ReadAll(io.LimitReader(r, 1<<30))
	if err != nil {
		return nil, err
	}
	var out []Packet
	var links []uint16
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
			links = links[:0]
		case blockIDB:
			if len(body) >= 2 {
				links = append(links, binary.LittleEndian.Uint16(body))
			}
		case blockEPB:
			if len(body) < 20 {
				break
			}
			iface := int(binary.LittleEndian.Uint32(body))
			us := uint64(binary.LittleEndian.Uint32(body[4:]))<<32 | uint64(binary.LittleEndian.Uint32(body[8:]))
			capLen := int(binary.LittleEndian.Uint32(body[12:]))
			wireLen := int(binary.LittleEndian.Uint32(body[16:]))
			if iface >= len(links) || links[iface] != LinkEthernet || 20+capLen > len(body) {
				break
			}
			if p, ok := NewPacket(time.UnixMicro(int64(us)).UTC(), body[20:20+capLen], wireLen); ok {
				out = append(out, p)
			}
		}
		at += total
	}
	return out, nil
}
