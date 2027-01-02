package listener

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// --- MQTT (port 1883) -------------------------------------------------------------------------------------------
//
// A broker. CONNECT carries the user name and password in clear; without
// research capture the decoy refuses them (not authorized). With it, it
// accepts and records what the client subscribes to and publishes: a
// wildcard subscription reads every device's messages, and a publish to a
// device's command topic is control.

func readMQTTLength(cv *conv) (int, error) {
	n, mult := 0, 1
	for i := 0; i < 4; i++ {
		b, err := cv.read(1)
		if err != nil {
			return 0, err
		}
		n += int(b[0]&0x7f) * mult
		if b[0]&0x80 == 0 {
			if n > protoReadMax {
				return 0, errLimit
			}
			return n, nil
		}
		mult *= 128
	}
	return 0, errLimit
}

// mqttReader reads the fields of one packet's body.
type mqttReader struct {
	b   []byte
	bad bool
}

func (r *mqttReader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *mqttReader) u16() int {
	v := r.take(2)
	if v == nil {
		return 0
	}
	return int(binary.BigEndian.Uint16(v))
}

func (r *mqttReader) str() string { return string(r.take(r.u16())) }

func (r *mqttReader) varint() int {
	n, mult := 0, 1
	for i := 0; i < 4; i++ {
		v := r.take(1)
		if v == nil {
			return 0
		}
		n += int(v[0]&0x7f) * mult
		if v[0]&0x80 == 0 {
			return n
		}
		mult *= 128
	}
	r.bad = true
	return 0
}

func serveMQTT(cv *conv, h hit) *wire.Detail {
	seen := h.visitor()
	var cred *wire.Credential
	var s session
	clientID, version := "", ""
	finish := func() *wire.Detail {
		d := cv.detail(facts("client_id", clientID, "protocol", version), fingerprint("mqtt", version, mqttIDFamily(clientID)))
		d.Credential, d.Session = cred, s.wire()
		return d
	}
	level := byte(4)
	for cv.round() == nil {
		head, err := cv.read(1)
		if err != nil {
			return finish()
		}
		n, err := readMQTTLength(cv)
		if err != nil {
			return finish()
		}
		body, err := cv.read(n)
		if err != nil {
			return finish()
		}
		r := &mqttReader{b: body}
		switch head[0] >> 4 {
		case 1: // CONNECT
			name := r.str()
			lv := r.take(1)
			flags := r.take(1)
			r.u16() // keep alive
			if r.bad || (name != "MQTT" && name != "MQIsdp") {
				return finish()
			}
			level = lv[0]
			version = map[byte]string{3: "3.1", 4: "3.1.1", 5: "5.0"}[level]
			if level == 5 {
				r.take(r.varint())
			}
			clientID = printable([]byte(r.str()), 64)
			if flags[0]&0x04 != 0 { // will
				if level == 5 {
					r.take(r.varint())
				}
				r.str()
				r.take(r.u16())
			}
			user, pass := "", []byte(nil)
			if flags[0]&0x80 != 0 {
				user = r.str()
			}
			if flags[0]&0x40 != 0 {
				pass = append([]byte{}, r.take(r.u16())...)
			}
			if user != "" || pass != nil {
				cred = protoCredential("mqtt", user, pass)
			}
			code := byte(0)
			if !cv.research {
				code = 5 // not authorized
				if level == 5 {
					code = 0x87
				}
			}
			ack := []byte{0x20, 2, 0, code}
			if level == 5 {
				ack = []byte{0x20, 3, 0, code, 0}
			}
			if cv.write(ack) != nil || code != 0 {
				return finish()
			}
			s.loggedIn = true
		case 8: // SUBSCRIBE
			id := r.take(2)
			if level == 5 {
				r.take(r.varint())
			}
			var granted, kept []byte
			for !r.bad && len(r.b) > 0 && len(granted) < 32 {
				topic := r.str()
				r.take(1)
				if !r.bad {
					s.command("subscribe " + topic)
					kept = append(kept, seen.mqttKept(topic, level)...)
					granted = append(granted, 0)
				}
			}
			if id == nil {
				return finish()
			}
			ack := append([]byte{0x90, byte(2 + len(granted))}, id...)
			if level == 5 {
				ack = append([]byte{0x90, byte(3 + len(granted))}, append(id, 0)...)
			}
			if cv.write(append(append(ack, granted...), kept...)) != nil {
				return finish()
			}
		case 3: // PUBLISH
			topic := r.str()
			qos := (head[0] >> 1) & 3
			var id []byte
			if qos > 0 {
				id = r.take(2)
			}
			if level == 5 {
				r.take(r.varint())
			}
			if r.bad {
				return finish()
			}
			payload := printable(r.b, 160)
			s.command("publish " + topic + " " + payload)
			if head[0]&1 != 0 { // To be kept for whoever subscribes later.
				seen.mqttKeep(topic, string(r.b))
			}
			for _, u := range urlsIn(string(r.b)) {
				s.url(u)
			}
			if qos > 0 && cv.write(append([]byte{map[byte]byte{1: 0x40, 2: 0x50, 3: 0x40}[qos], 2}, id...)) != nil { // PUBACK, PUBREC
				return finish()
			}
		case 6: // PUBREL
			if id := r.take(2); id == nil || cv.write(append([]byte{0x70, 2}, id...)) != nil {
				return finish()
			}
		case 12: // PINGREQ
			if cv.write([]byte{0xd0, 0}) != nil {
				return finish()
			}
		case 14: // DISCONNECT
			return finish()
		default:
			if cred == nil && !s.loggedIn {
				return finish()
			}
		}
	}
	return finish()
}

// mqttIDFamily is a client id without its random part (mosqsub|1234-host,
// paho12345).
func mqttIDFamily(id string) string {
	return strings.TrimRight(strings.Split(strings.Split(id, "|")[0], "-")[0], "0123456789")
}

// --- SIP (UDP port 5060) ----------------------------------------------------------------------------------------
//
// A PBX. Scanners (SIPVicious's "friendly-scanner") send OPTIONS, then
// REGISTER to guess extensions and passwords, then INVITE to place calls at
// the owner's expense. Every request gets the answer a PBX gives; a digest
// sign-in names its user, and a call to an outside number is toll fraud.

func serveSIP(data []byte, peer net.Addr, reply func([]byte), p *Persona) *wire.Detail {
	text := string(data)
	head, _, _ := strings.Cut(text, "\r\n\r\n")
	lines := strings.Split(head, "\r\n")
	if len(lines) == 0 {
		return nil
	}
	method, rest, ok := strings.Cut(lines[0], " ")
	uri, version, _ := strings.Cut(rest, " ")
	if !ok || !strings.HasPrefix(version, "SIP/2.0") || len(method) > 16 {
		return nil
	}
	hdr := map[string]string{}
	var vias []string
	for _, l := range lines[1:] {
		name, value, _ := strings.Cut(l, ":")
		name = strings.ToLower(strings.TrimSpace(name))
		value = strings.TrimSpace(value)
		switch name {
		case "v":
			name = "via"
		case "f":
			name = "from"
		case "t":
			name = "to"
		case "i":
			name = "call-id"
		}
		if name == "via" {
			vias = append(vias, value)
		}
		if _, seen := hdr[name]; !seen {
			hdr[name] = value
		}
	}
	var cred *wire.Credential
	if auth := hdr["authorization"] + hdr["proxy-authorization"]; auth != "" {
		if _, after, ok := strings.Cut(auth, `username="`); ok {
			user, _, _ := strings.Cut(after, `"`)
			cred = protoCredential("sip", user, nil)
		}
	}
	dialed := sipUser(uri)
	ua := printable([]byte(hdr["user-agent"]), 120)
	f := []string{"method", method, "user_agent", ua, "from", sipUser(hdr["from"]), "to", sipUser(hdr["to"])}
	var s *wire.Session
	switch method {
	case "INVITE":
		f = append(f, "dialed", dialed)
		if tollFraud(dialed) {
			s = &wire.Session{Commands: []string{"INVITE " + printable([]byte(dialed), 64)}, Exploit: "sip-toll-fraud"}
		}
	}
	status := "404 Not Found"
	extra := ""
	switch method {
	case "OPTIONS":
		status = "200 OK"
		extra = "Allow: INVITE, ACK, CANCEL, OPTIONS, BYE, REFER, SUBSCRIBE, NOTIFY, INFO, PUBLISH, MESSAGE\r\nAccept: application/sdp\r\n"
	case "REGISTER", "INVITE", "SUBSCRIBE", "MESSAGE":
		if cred == nil {
			status = "401 Unauthorized"
			extra = fmt.Sprintf("WWW-Authenticate: Digest algorithm=MD5, realm=\"asterisk\", nonce=\"%s\"\r\n", newUUID()[:8])
		} else {
			status = "403 Forbidden"
		}
	case "ACK", "BYE", "CANCEL":
		return &wire.Detail{V: detailV2, Stream: &wire.StreamDetail{BytesIn: len(data), Facts: facts(f...),
			ToolFP: fingerprint("sip", uaFamily(ua))}, Credential: cred, Session: s}
	}
	var b strings.Builder
	b.WriteString("SIP/2.0 " + status + "\r\n")
	for _, v := range vias {
		b.WriteString("Via: " + v + "\r\n")
	}
	to := hdr["to"]
	if !strings.Contains(to, "tag=") {
		to += ";tag=as" + newUUID()[:8]
	}
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: %s\r\nServer: Asterisk PBX %s\r\n%sContent-Length: 0\r\n\r\n",
		hdr["from"], to, hdr["call-id"], hdr["cseq"], p.Asterisk, extra)
	reply([]byte(b.String()))
	return &wire.Detail{V: detailV2, Stream: &wire.StreamDetail{BytesIn: len(data), BytesOut: b.Len(), Facts: facts(f...),
		ToolFP: fingerprint("sip", uaFamily(ua))}, Credential: cred, Session: s}
}

// sipUser is the user part of a SIP URI or a From/To value.
func sipUser(v string) string {
	if _, after, ok := strings.Cut(v, "sip:"); ok {
		user, _, _ := strings.Cut(after, "@")
		user, _, _ = strings.Cut(user, ";")
		user, _, _ = strings.Cut(user, ">")
		return printable([]byte(user), 64)
	}
	return ""
}

// tollFraud says whether a dialed number is an outside call: an
// international prefix, or long enough to be a full number.
func tollFraud(n string) bool {
	digits := strings.TrimLeft(n, "+")
	for _, c := range digits {
		if c < '0' || c > '9' {
			return false
		}
	}
	return strings.HasPrefix(n, "+") || strings.HasPrefix(n, "00") || strings.HasPrefix(n, "011") || len(digits) >= 10
}

// --- Android Debug Bridge (port 5555) --------------------------------------------------------------------------
//
// Devices with ADB open on the network are found by botnets (ADB.Miner,
// Fbot) that open a shell and download their payload. Without research
// capture the decoy asks for a key (AUTH) and names the key it is offered;
// with it, it answers as an Android TV box and records the shell commands.

const (
	adbCNXN = 0x4e584e43
	adbAUTH = 0x48545541
	adbOPEN = 0x4e45504f
	adbOKAY = 0x59414b4f
	adbWRTE = 0x45545257
	adbCLSE = 0x45534c43
)

func adbPacket(cmd, arg0, arg1 uint32, data []byte) []byte {
	out := make([]byte, 24, 24+len(data))
	binary.LittleEndian.PutUint32(out, cmd)
	binary.LittleEndian.PutUint32(out[4:], arg0)
	binary.LittleEndian.PutUint32(out[8:], arg1)
	binary.LittleEndian.PutUint32(out[12:], uint32(len(data)))
	var sum uint32
	for _, b := range data {
		sum += uint32(b)
	}
	binary.LittleEndian.PutUint32(out[16:], sum)
	binary.LittleEndian.PutUint32(out[20:], cmd^0xffffffff)
	return append(out, data...)
}

func serveADB(cv *conv, h hit) *wire.Detail {
	var cred *wire.Credential
	var s session
	banner := ""
	finish := func() *wire.Detail {
		d := cv.detail(facts("banner", banner), fingerprint("adb", banner))
		d.Credential, d.Session = cred, s.wire()
		return d
	}
	local := uint32(1)
	for cv.round() == nil {
		head, err := cv.read(24)
		if err != nil {
			return finish()
		}
		cmd, arg0 := binary.LittleEndian.Uint32(head), binary.LittleEndian.Uint32(head[4:])
		n := binary.LittleEndian.Uint32(head[12:])
		if binary.LittleEndian.Uint32(head[20:]) != cmd^0xffffffff || n > 256<<10 {
			return finish()
		}
		data, err := cv.read(int(n))
		if err != nil {
			return finish()
		}
		var out []byte
		switch cmd {
		case adbCNXN:
			banner = printable([]byte(strings.TrimRight(string(data), "\x00")), 120)
			if cv.research {
				s.loggedIn = true
				out = adbPacket(adbCNXN, 0x01000001, 256<<10,
					[]byte("device::"+cv.persona().ADB+"features=shell_v2,cmd,stat_v2\x00"))
			} else {
				token := make([]byte, 20)
				rand.Read(token)
				out = adbPacket(adbAUTH, 1, 0, token)
			}
		case adbAUTH:
			if arg0 == 3 { // RSAPUBLICKEY: "<base64 key> user@host"
				key := strings.TrimRight(string(data), "\x00")
				b64, who, _ := strings.Cut(key, " ")
				sum := sha256.Sum256([]byte(b64))
				cred = protoCredential("adb", who, nil)
				cred.ClientName = hex.EncodeToString(sum[:8])
				return finish()
			}
			if arg0 == 2 { // SIGNATURE: the key is unknown; ask for it.
				token := make([]byte, 20)
				rand.Read(token)
				out = adbPacket(adbAUTH, 1, 0, token)
			}
		case adbOPEN:
			if !cv.research {
				return finish()
			}
			dest := strings.TrimRight(string(data), "\x00")
			remote := arg0
			s.command(dest)
			for _, u := range urlsIn(dest) {
				s.url(u)
			}
			if strings.HasPrefix(dest, "shell") && (shellish(dest) || strings.Contains(dest, "wget") || strings.Contains(dest, "curl") ||
				strings.Contains(dest, "pm install")) {
				s.exploit = "adb-shell-exec"
			}
			local++
			said := ""
			if command, ok := strings.CutPrefix(dest, "shell"); ok {
				_, command, _ = strings.Cut(command, ":")
				said = adbSays(command, cv.persona())
			}
			out = adbPacket(adbOKAY, local, remote, nil)
			if said != "" {
				out = append(out, adbPacket(adbWRTE, local, remote, []byte(said))...)
			}
			out = append(out, adbPacket(adbCLSE, local, remote, nil)...)
		case adbWRTE:
			out = adbPacket(adbOKAY, binary.LittleEndian.Uint32(head[8:]), arg0, nil)
			if cv.research {
				s.command("write " + printable(data, 120))
			}
		case adbOKAY, adbCLSE:
			continue
		default:
			return finish()
		}
		if out != nil && cv.write(out) != nil {
			return finish()
		}
	}
	return finish()
}
