package listener

import (
	"encoding/binary"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// --- DICOM (port 104 or 11112) ----------------------------------------------------------------------------------
//
// A PACS (imaging archive). An association request names the caller's and the
// archive's application entity titles and the services it wants (echo, find,
// store, move). Without research capture the decoy rejects the calling title;
// with it, it accepts, answers C-ECHO and records the other requests, then
// aborts. No image or patient data is kept: only the service names.

var dicomSOPNames = map[string]string{
	"1.2.840.10008.1.1":           "Verification",
	"1.2.840.10008.5.1.4.1.2.1.1": "PatientRootFind",
	"1.2.840.10008.5.1.4.1.2.1.2": "PatientRootMove",
	"1.2.840.10008.5.1.4.1.2.1.3": "PatientRootGet",
	"1.2.840.10008.5.1.4.1.2.2.1": "StudyRootFind",
	"1.2.840.10008.5.1.4.1.2.2.2": "StudyRootMove",
	"1.2.840.10008.5.1.4.1.2.2.3": "StudyRootGet",
	"1.2.840.10008.5.1.4.1.1.2":   "CTImageStorage",
	"1.2.840.10008.5.1.4.1.1.4":   "MRImageStorage",
	"1.2.840.10008.5.1.4.1.1.7":   "SecondaryCaptureStorage",
	"1.2.840.10008.5.1.4.31":      "ModalityWorklistFind",
}

var dimseCommands = map[uint16]string{0x0001: "C-STORE", 0x0010: "C-GET", 0x0020: "C-FIND", 0x0021: "C-MOVE", 0x0030: "C-ECHO"}

func serveDICOM(cv *conv, h hit) *wire.Detail {
	var s session
	calling, called, impl := "", "", ""
	var services []string
	finish := func() *wire.Detail {
		d := cv.detail(facts("calling_ae", calling, "called_ae", called, "implementation", impl,
			"services", strings.Join(services, ",")), fingerprint("dicom", impl, strings.Join(services, ",")))
		d.Session = s.wire()
		return d
	}
	var contexts [][2]byte // presentation context id, accepted
	for cv.round() == nil {
		head, err := cv.read(6)
		if err != nil {
			return finish()
		}
		typ, n := head[0], binary.BigEndian.Uint32(head[2:])
		if n > protoReadMax {
			return finish()
		}
		body, err := cv.read(int(n))
		if err != nil {
			return finish()
		}
		switch typ {
		case 0x01: // A-ASSOCIATE-RQ
			if len(body) < 68 {
				return finish()
			}
			called = printable([]byte(strings.TrimSpace(string(body[4:20]))), 16)
			calling = printable([]byte(strings.TrimSpace(string(body[20:36]))), 16)
			for at := 68; at+4 <= len(body); {
				itype, il := body[at], int(binary.BigEndian.Uint16(body[at+2:]))
				if at+4+il > len(body) {
					break
				}
				item := body[at+4 : at+4+il]
				switch itype {
				case 0x20: // presentation context
					if len(item) >= 4 {
						contexts = append(contexts, [2]byte{item[0], 0})
						for sub := 4; sub+4 <= len(item); {
							st, sl := item[sub], int(binary.BigEndian.Uint16(item[sub+2:]))
							if sub+4+sl > len(item) {
								break
							}
							if st == 0x30 && len(services) < 12 {
								uid := strings.TrimRight(string(item[sub+4:sub+4+sl]), "\x00")
								name := dicomSOPNames[uid]
								if name == "" {
									name = printable([]byte(uid), 64)
								}
								services = append(services, name)
							}
							sub += 4 + sl
						}
					}
				case 0x50: // user information
					for sub := 0; sub+4 <= len(item); {
						st, sl := item[sub], int(binary.BigEndian.Uint16(item[sub+2:]))
						if sub+4+sl > len(item) {
							break
						}
						if st == 0x55 {
							impl = printable(item[sub+4:sub+4+sl], 16)
						} else if st == 0x52 && impl == "" {
							impl = printable(item[sub+4:sub+4+sl], 64)
						}
						sub += 4 + sl
					}
				}
				at += 4 + il
			}
			if !cv.research {
				cv.write([]byte{0x03, 0, 0, 0, 0, 4, 0, 1, 1, 3}) // A-ASSOCIATE-RJ: permanent, calling AE title not recognized
				return finish()
			}
			s.loggedIn = true
			if cv.write(dicomAccept(body, contexts)) != nil {
				return finish()
			}
		case 0x04: // P-DATA-TF
			cmd, id, ctx := dimseCommand(body)
			if cmd == "" {
				continue
			}
			s.command(cmd)
			if cmd != "C-ECHO" {
				if cmd == "C-MOVE" || cmd == "C-GET" || cmd == "C-FIND" {
					s.exploit = "dicom-data-query"
				}
				cv.write([]byte{0x07, 0, 0, 0, 0, 4, 0, 0, 0, 0}) // A-ABORT
				return finish()
			}
			if cv.write(dicomEchoResponse(ctx, id)) != nil {
				return finish()
			}
		case 0x05: // A-RELEASE-RQ
			cv.write([]byte{0x06, 0, 0, 0, 0, 4, 0, 0, 0, 0})
			return finish()
		default:
			return finish()
		}
	}
	return finish()
}

// dicomAccept is an A-ASSOCIATE-AC accepting every presentation context with
// Implicit VR Little Endian.
func dicomAccept(rq []byte, contexts [][2]byte) []byte {
	body := append([]byte{0, 1, 0, 0}, rq[4:68]...)
	item := func(t byte, v []byte) {
		body = append(body, t, 0)
		body = binary.BigEndian.AppendUint16(body, uint16(len(v)))
		body = append(body, v...)
	}
	item(0x10, []byte("1.2.840.10008.3.1.1.1"))
	for _, c := range contexts {
		ts := []byte("1.2.840.10008.1.2")
		v := []byte{c[0], 0, 0, 0, 0x40, 0}
		v = binary.BigEndian.AppendUint16(v, uint16(len(ts)))
		item(0x21, append(v, ts...))
	}
	user := []byte{0x51, 0, 0, 4, 0, 0, 0x40, 0}
	uid := []byte("1.2.276.0.7230010.3.0.3.6.7")
	user = append(append(append(user, 0x52, 0), byte(len(uid)>>8), byte(len(uid))), uid...)
	name := []byte("OFFIS_DCMTK_367")
	user = append(append(append(user, 0x55, 0), byte(len(name)>>8), byte(len(name))), name...)
	item(0x50, user)
	out := []byte{0x02, 0}
	out = binary.BigEndian.AppendUint32(out, uint32(len(body)))
	return append(out, body...)
}

// dimseCommand reads the command field and message id of a command set in a
// P-DATA-TF, and its presentation context.
func dimseCommand(body []byte) (string, uint16, byte) {
	if len(body) < 6 {
		return "", 0, 0
	}
	n := int(binary.BigEndian.Uint32(body))
	if n < 2 || 4+n > len(body) || body[5]&0x01 == 0 { // not a command fragment
		return "", 0, 0
	}
	ctx, data := body[4], body[6:4+n]
	var field, id uint16
	for at := 0; at+8 <= len(data); {
		group, elem := binary.LittleEndian.Uint16(data[at:]), binary.LittleEndian.Uint16(data[at+2:])
		l := int(binary.LittleEndian.Uint32(data[at+4:]))
		if l < 0 || at+8+l > len(data) {
			break
		}
		v := data[at+8 : at+8+l]
		if group == 0 && elem == 0x0100 && l == 2 {
			field = binary.LittleEndian.Uint16(v)
		}
		if group == 0 && elem == 0x0110 && l == 2 {
			id = binary.LittleEndian.Uint16(v)
		}
		at += 8 + l
	}
	name := dimseCommands[field]
	if name == "" && field != 0 {
		name = "DIMSE-" + string("0123456789abcdef"[field>>12]) + string("0123456789abcdef"[field>>8&15]) +
			string("0123456789abcdef"[field>>4&15]) + string("0123456789abcdef"[field&15])
	}
	return name, id, ctx
}

func dicomEchoResponse(ctx byte, id uint16) []byte {
	elem := func(e uint16, v []byte) []byte {
		out := binary.LittleEndian.AppendUint16(nil, 0)
		out = binary.LittleEndian.AppendUint16(out, e)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(v)))
		return append(out, v...)
	}
	u16 := func(v uint16) []byte { return binary.LittleEndian.AppendUint16(nil, v) }
	uid := []byte("1.2.840.10008.1.1\x00")
	set := append(elem(0x0002, uid), elem(0x0100, u16(0x8030))...)
	set = append(set, elem(0x0120, u16(id))...)
	set = append(set, elem(0x0800, u16(0x0101))...)
	set = append(set, elem(0x0900, u16(0))...)
	cmd := append(elem(0x0000, binary.LittleEndian.AppendUint32(nil, uint32(len(set)))), set...)
	pdv := binary.BigEndian.AppendUint32(nil, uint32(len(cmd)+2))
	pdv = append(append(pdv, ctx, 0x03), cmd...)
	out := []byte{0x04, 0}
	out = binary.BigEndian.AppendUint32(out, uint32(len(pdv)))
	return append(out, pdv...)
}

// --- HL7 v2 over MLLP (port 2575) ------------------------------------------------------------------------------
//
// A hospital interface engine. A message is framed by 0x0B and 0x1C 0x0D; its
// MSH segment names the sending application and facility and the message
// type. The decoy acknowledges (AA with research capture, AR without) and
// keeps only the segment names and the header: never a patient's data.

// hl7Name is what a listener's banner may name the HL7 decoy: its application
// and its facility (MSH-3 and MSH-4), "LAB|MAIN".
var hl7Name = regexp.MustCompile(`^([A-Za-z0-9 ._-]{1,20})\|([A-Za-z0-9 ._-]{1,20})$`)

// hl7Sent counts the messages this run has sent, for their control numbers.
var hl7Sent atomic.Int64

// hl7Ack acknowledges the message whose MSH fields get reads, as an interface
// engine does: from the application and facility the plan names, else the
// persona's, at the time it is, under a control number of its own.
func hl7Ack(banner string, p *Persona, get func(int) string, code string, now time.Time) string {
	app, site := p.HL7App, p.HL7Site
	if m := hl7Name.FindStringSubmatch(banner); m != nil {
		app, site = m[1], m[2]
	}
	version := firstOf(get(11), "2.5")
	kind := "ACK"
	if _, trigger, ok := strings.Cut(get(8), "^"); ok {
		trigger, _, _ = strings.Cut(trigger, "^")
		kind += "^" + trigger
		if version >= "2.3.1" {
			kind += "^ACK"
		}
	}
	return strings.Join([]string{"MSH", "^~\\&", app, site, get(2), get(3), now.Format("20060102150405"), "", kind,
		strconv.FormatInt(int64(p.HL7Control)+hl7Sent.Add(1), 10), firstOf(get(10), "P"), version}, "|") +
		"\rMSA|" + code + "|" + get(9) + "\r"
}

func serveHL7(cv *conv, h hit) *wire.Detail {
	var s session
	sender, facility, kind, version := "", "", "", ""
	var segments []string
	finish := func() *wire.Detail {
		d := cv.detail(facts("sending_application", sender, "sending_facility", facility, "message_type", kind,
			"version", version, "segments", strings.Join(segments, ",")), fingerprint("hl7", sender, version))
		d.Session = s.wire()
		return d
	}
	for cv.round() == nil {
		b, err := cv.read(1)
		if err != nil || b[0] != 0x0b {
			return finish()
		}
		var msg []byte
		for {
			c, err := cv.read(1)
			if err != nil {
				return finish()
			}
			if c[0] == 0x1c {
				cv.read(1)
				break
			}
			if len(msg) >= protoReadMax {
				return finish()
			}
			msg = append(msg, c[0])
		}
		segs := strings.FieldsFunc(string(msg), func(r rune) bool { return r == '\r' || r == '\n' })
		if len(segs) == 0 || !strings.HasPrefix(segs[0], "MSH") || len(segs[0]) < 8 {
			return finish()
		}
		sep := string(segs[0][3])
		f := strings.Split(segs[0], sep)
		get := func(i int) string {
			if i < len(f) {
				return printable([]byte(f[i]), 64)
			}
			return ""
		}
		sender, facility, kind, version = get(2), get(3), get(8), get(11)
		for _, seg := range segs {
			if len(seg) >= 3 && len(segments) < 16 {
				segments = append(segments, printable([]byte(seg[:3]), 3))
			}
		}
		code := "AR"
		if cv.research {
			code = "AA"
			s.loggedIn = true
			s.command(kind + " from " + sender + "@" + facility)
		}
		ack := hl7Ack(h.p.listener.Banner, cv.persona(), get, code, time.Now())
		if cv.write(append(append([]byte{0x0b}, ack...), 0x1c, 0x0d)) != nil {
			return finish()
		}
	}
	return finish()
}
