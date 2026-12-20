package listener

import (
	"net"
	"strings"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The SNMP decoy (UDP 161): it reads a v1 or v2c request's community string
// (cleartext by design, so a credential) and the OIDs asked for, and answers
// nothing, as an agent does to a wrong community. A v3 request names its
// version only.

func serveSNMP(data []byte, peer net.Addr, reply func([]byte), _ *Persona) *wire.Detail {
	start := time.Now()
	msg, _, err := readTLV(data)
	if err != nil || msg.tag != 0x30 {
		return nil
	}
	parts, _ := children(msg.value)
	if len(parts) < 2 || parts[0].tag != 0x02 {
		return nil
	}
	version := map[int]string{0: "1", 1: "2c", 3: "3"}[berInt(parts[0].value)]
	d := &wire.Detail{V: detailV2, Stream: &wire.StreamDetail{BytesIn: len(data),
		DurationMS: int(time.Since(start).Milliseconds())}}
	f := []string{"version", version}
	if version == "3" || len(parts) < 3 || parts[1].tag != 0x04 {
		d.Stream.Facts, d.Stream.ToolFP = facts(f...), fingerprint("snmp", version)
		return d
	}
	community := parts[1].value
	pdu := parts[2]
	f = append(f, "pdu", map[byte]string{0xa0: "get", 0xa1: "getnext", 0xa3: "set", 0xa5: "getbulk"}[pdu.tag])
	fields, _ := children(pdu.value)
	var oids []string
	if len(fields) >= 4 {
		binds, _ := children(fields[3].value)
		for _, b := range binds {
			pair, _ := children(b.value)
			if len(pair) > 0 && pair[0].tag == 0x06 && len(oids) < 8 {
				oids = append(oids, oidString(pair[0].value))
			}
		}
	}
	f = append(f, "oids", strings.Join(oids, ","))
	d.Stream.Facts, d.Stream.ToolFP = facts(f...), fingerprint("snmp", version, f[3], strings.Join(oids, ","))
	d.Credential = protoCredential("snmp-community", "", community)
	return d
}
