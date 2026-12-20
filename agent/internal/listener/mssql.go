package listener

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The MSSQL decoy (TDS, port 1433): PRELOGIN without encryption, then a
// LOGIN7 refused with error 18456. A SQL login's password is obfuscated, not
// encrypted, so it is read back (and sent only for research capture); a
// Windows login runs NTLM through SSPI tokens until its AUTHENTICATE.

const (
	tdsPrelogin = 0x12
	tdsLogin7   = 0x10
	tdsSSPI     = 0x11
	tdsReply    = 0x04
)

func readTDS(cv *conv) (byte, []byte, error) {
	if err := cv.round(); err != nil {
		return 0, nil, err
	}
	var kind byte
	var out []byte
	for i := 0; i < 8; i++ { // a message may span packets; at most eight
		head, err := cv.read(8)
		if err != nil {
			return 0, nil, err
		}
		n := int(binary.BigEndian.Uint16(head[2:]))
		if n < 8 {
			return 0, nil, errLimit
		}
		body, err := cv.read(n - 8)
		if err != nil {
			return 0, nil, err
		}
		kind, out = head[0], append(out, body...)
		if head[1]&1 != 0 { // end of message
			return kind, out, nil
		}
	}
	return 0, nil, errLimit
}

func tdsPacket(kind byte, body []byte) []byte {
	n := len(body) + 8
	return append([]byte{kind, 1, byte(n >> 8), byte(n), 0, 0, 1, 0}, body...)
}

// preloginReply answers the options the client sent, in its order, as SQL
// Server does: version, encryption (not supported), instance, thread id, MARS.
func preloginReply(asked []byte, p *Persona) []byte {
	values := map[byte][]byte{0: {byte(p.MSSQL[0]), byte(p.MSSQL[1]), byte(p.MSSQL[2] >> 8), byte(p.MSSQL[2]), 0, 0}, 1: {2}, 2: {0}, 3: {}, 4: {0}, 6: {0}}
	var ids []byte
	for _, id := range asked {
		if _, ok := values[id]; ok {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		ids = []byte{0, 1, 2, 3, 4}
	}
	head := 5*len(ids) + 1
	var table, data []byte
	for _, id := range ids {
		v := values[id]
		table = append(table, id, byte((head+len(data))>>8), byte(head+len(data)), 0, byte(len(v)))
		data = append(data, v...)
	}
	return tdsPacket(tdsReply, append(append(table, 0xff), data...))
}

func usVarchar(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := binary.LittleEndian.AppendUint16(nil, uint16(len(u)))
	for _, r := range u {
		out = binary.LittleEndian.AppendUint16(out, r)
	}
	return out
}

func bVarchar(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := []byte{byte(len(u))}
	for _, r := range u {
		out = binary.LittleEndian.AppendUint16(out, r)
	}
	return out
}

func loginFailed(user, host string) []byte {
	var body []byte
	body = binary.LittleEndian.AppendUint32(body, 18456)
	body = append(body, 1, 14)
	body = append(body, usVarchar(fmt.Sprintf("Login failed for user '%s'.", user))...)
	body = append(body, bVarchar(host)...)
	body = append(body, bVarchar("")...)
	body = binary.LittleEndian.AppendUint32(body, 1)
	token := append([]byte{0xaa}, binary.LittleEndian.AppendUint16(nil, uint16(len(body)))...)
	token = append(token, body...)
	done := []byte{0xfd, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	return tdsPacket(tdsReply, append(token, done...))
}

func utf16Field(b []byte, at int) string {
	if len(b) < at+4 {
		return ""
	}
	off, n := int(binary.LittleEndian.Uint16(b[at:])), 2*int(binary.LittleEndian.Uint16(b[at+2:]))
	if off+n > len(b) {
		return ""
	}
	return ntlmText(b[off:off+n], true)
}

// tdsPassword reads back a LOGIN7 password: each byte XORed with 0xA5, then
// its nibbles swapped.
func tdsPassword(b []byte, at int) []byte {
	if len(b) < at+4 {
		return nil
	}
	off, n := int(binary.LittleEndian.Uint16(b[at:])), 2*int(binary.LittleEndian.Uint16(b[at+2:]))
	if off+n > len(b) {
		return nil
	}
	raw := make([]byte, n)
	for i, c := range b[off : off+n] {
		c ^= 0xa5
		raw[i] = c<<4 | c>>4
	}
	return []byte(ntlmText(raw, true))
}

func serveMSSQL(cv *conv, h hit) *wire.Detail {
	_, host := names(h.p.listener.Banner, cv.persona())
	ntlm := newNTLM(h.p.listener.Banner, cv.persona())
	f := map[string]string{}
	var cred *wire.Credential
	tool := ""
	finish := func() *wire.Detail {
		d := cv.detail(facts("tds", f["tds"], "client_version", f["client_version"], "library", f["library"],
			"database", f["database"], "encryption", f["encryption"], "server", f["server"]),
			fingerprint("mssql", f["encryption"], f["tds"], f["client_version"], f["library"], tool))
		d.Credential = cred
		return d
	}
	for {
		kind, msg, err := readTDS(cv)
		if err != nil {
			return finish()
		}
		switch kind {
		case tdsPrelogin:
			var asked []byte
			for i := 0; i+5 <= len(msg) && msg[i] != 0xff; i += 5 {
				asked = append(asked, msg[i])
				off, n := int(binary.BigEndian.Uint16(msg[i+1:])), int(binary.BigEndian.Uint16(msg[i+3:]))
				if off+n > len(msg) {
					break
				}
				switch msg[i] {
				case 0:
					if n >= 6 {
						v := msg[off : off+6]
						f["client_version"] = fmt.Sprintf("%d.%d.%d", v[0], v[1], binary.BigEndian.Uint16(v[2:]))
					}
				case 1:
					if n >= 1 {
						f["encryption"] = fmt.Sprint(msg[off])
					}
				}
			}
			if cv.write(preloginReply(asked, cv.persona())) != nil {
				return finish()
			}
		case tdsLogin7:
			if len(msg) < 94 {
				return finish()
			}
			f["tds"] = fmt.Sprintf("%08x", binary.LittleEndian.Uint32(msg[4:]))
			user := utf16Field(msg, 40)
			f["library"] = printable([]byte(utf16Field(msg, 60)), 64)
			f["database"] = printable([]byte(utf16Field(msg, 68)), 120)
			f["server"] = printable([]byte(utf16Field(msg, 52)), 120)
			app := utf16Field(msg, 48)
			hostname := utf16Field(msg, 36)
			if msg[25]&0x80 != 0 { // integrated security: NTLM in the SSPI field
				off, n := int(binary.LittleEndian.Uint16(msg[78:])), int(binary.LittleEndian.Uint16(msg[80:]))
				if off+n > len(msg) {
					return finish()
				}
				reply, _, _ := ntlm.exchange(msg[off : off+n])
				if reply == nil {
					return finish()
				}
				token := append([]byte{0xed}, binary.LittleEndian.AppendUint16(nil, uint16(len(reply)))...)
				if cv.write(tdsPacket(tdsReply, append(token, reply...))) != nil {
					return finish()
				}
				continue
			}
			cred = protoCredential("mssql", user, tdsPassword(msg, 44))
			cred.Workstation, cred.ClientName = printable([]byte(hostname), usernameMax), printable([]byte(app), usernameMax)
			cv.write(loginFailed(user, host))
			return finish()
		case tdsSSPI:
			if _, got, fp := ntlm.exchange(msg); got != nil {
				cred, tool = got, fp
				cv.write(loginFailed(got.Domain+`\`+got.Username, host))
			}
			return finish()
		default:
			return finish()
		}
	}
}
