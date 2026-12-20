package listener

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The MySQL decoy (port 3306): a v10 handshake offering
// mysql_native_password, the client's HandshakeResponse read (user, database,
// its connect attributes, the scramble for the manager to test), and
// ER_ACCESS_DENIED. With research capture the sign-in is accepted and a few
// queries are answered, so a scanner shows its next step.

func readMySQL(cv *conv) (byte, []byte, error) {
	if err := cv.round(); err != nil {
		return 0, nil, err
	}
	head, err := cv.read(4)
	if err != nil {
		return 0, nil, err
	}
	body, err := cv.read(int(head[0]) | int(head[1])<<8 | int(head[2])<<16)
	return head[3], body, err
}

func mysqlPacket(seq byte, body []byte) []byte {
	n := len(body)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}, body...)
}

func mysqlHandshake(nonce []byte, p *Persona) []byte {
	b := []byte{10}
	b = append(b, p.MySQL+"\x00"...)
	b = binary.LittleEndian.AppendUint32(b, uint32(8+p.Seed%90000)) // the connection id
	b = append(b, nonce[:8]...)
	b = append(b, 0)
	caps := uint32(0xdfffffff) &^ (1 << 11) // everything but SSL
	b = binary.LittleEndian.AppendUint16(b, uint16(caps))
	b = append(b, 255)                         // utf8mb4
	b = binary.LittleEndian.AppendUint16(b, 2) // autocommit
	b = binary.LittleEndian.AppendUint16(b, uint16(caps>>16))
	b = append(b, 21)
	b = append(b, make([]byte, 10)...)
	b = append(b, nonce[8:]...)
	b = append(b, 0)
	return append(b, "mysql_native_password\x00"...)
}

func mysqlErr(seq byte, code uint16, state, message string) []byte {
	b := []byte{0xff}
	b = binary.LittleEndian.AppendUint16(b, code)
	b = append(b, '#')
	b = append(b, state...)
	return mysqlPacket(seq, append(b, message...))
}

func mysqlOK(seq byte) []byte {
	return mysqlPacket(seq, []byte{0, 0, 0, 2, 0, 0, 0})
}

func lenenc(b []byte) (int, []byte) {
	if len(b) == 0 {
		return 0, nil
	}
	switch c := b[0]; {
	case c < 0xfb:
		return int(c), b[1:]
	case c == 0xfc && len(b) >= 3:
		return int(binary.LittleEndian.Uint16(b[1:])), b[3:]
	case c == 0xfd && len(b) >= 4:
		return int(b[1]) | int(b[2])<<8 | int(b[3])<<16, b[4:]
	}
	return 0, nil
}

func cstring(b []byte) (string, []byte) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return string(b), nil
	}
	return string(b[:i]), b[i+1:]
}

// mysqlResponse reads a HandshakeResponse41.
type mysqlLogin struct {
	user, db, plugin string
	scramble         []byte
	caps             uint32
	attrs            map[string]string
}

func parseMySQLLogin(b []byte) (mysqlLogin, bool) {
	var l mysqlLogin
	if len(b) < 32 {
		return l, false
	}
	l.caps = binary.LittleEndian.Uint32(b)
	rest := b[32:]
	l.user, rest = cstring(rest)
	switch {
	case l.caps&(1<<21) != 0: // PLUGIN_AUTH_LENENC_CLIENT_DATA
		n, r := lenenc(rest)
		if n > len(r) {
			return l, false
		}
		l.scramble, rest = r[:n], r[n:]
	case l.caps&(1<<15) != 0 && len(rest) > 0: // SECURE_CONNECTION
		n := int(rest[0])
		if n+1 > len(rest) {
			return l, false
		}
		l.scramble, rest = rest[1:1+n], rest[1+n:]
	default:
		var s string
		s, rest = cstring(rest)
		l.scramble = []byte(s)
	}
	if l.caps&(1<<3) != 0 { // CONNECT_WITH_DB
		l.db, rest = cstring(rest)
	}
	if l.caps&(1<<19) != 0 { // PLUGIN_AUTH
		l.plugin, rest = cstring(rest)
	}
	if l.caps&(1<<20) != 0 { // CONNECT_ATTRS
		n, r := lenenc(rest)
		if n <= len(r) {
			attrs := r[:n]
			l.attrs = map[string]string{}
			for len(attrs) > 0 && len(l.attrs) < 16 {
				k, a := lenenc(attrs)
				if k > len(a) {
					break
				}
				key := string(a[:k])
				v, b2 := lenenc(a[k:])
				if v > len(b2) {
					break
				}
				l.attrs[key], attrs = string(b2[:v]), b2[v:]
			}
		}
	}
	return l, true
}

func serveMySQL(cv *conv, h hit) *wire.Detail {
	nonce := make([]byte, 20)
	rand.Read(nonce)
	for i := range nonce { // printable, no NUL, as servers send
		nonce[i] = 0x21 + nonce[i]%0x5e
	}
	var cred *wire.Credential
	var s session
	f := map[string]string{}
	tool := ""
	finish := func() *wire.Detail {
		d := cv.detail(facts("client", f["client"], "client_version", f["client_version"], "os", f["os"],
			"program", f["program"], "database", f["database"], "plugin", f["plugin"]), tool)
		d.Credential, d.Session = cred, s.wire()
		return d
	}
	if cv.write(mysqlPacket(0, mysqlHandshake(nonce, cv.persona()))) != nil {
		return finish()
	}
	_, body, err := readMySQL(cv)
	if err != nil {
		return finish()
	}
	login, ok := parseMySQLLogin(body)
	if !ok {
		return finish()
	}
	f["client"], f["client_version"], f["os"] = login.attrs["_client_name"], login.attrs["_client_version"], login.attrs["_os"]
	f["program"], f["database"], f["plugin"] = login.attrs["program_name"], login.db, login.plugin
	keys := make([]string, 0, len(login.attrs))
	for k := range login.attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	tool = fingerprint("mysql", fmt.Sprintf("%08x", login.caps), login.plugin, strings.Join(keys, ","),
		login.attrs["_client_name"], login.attrs["_client_version"])
	cred = protoCredential("mysql", login.user, nil)
	cred.ClientName = printable([]byte(login.attrs["program_name"]), usernameMax)
	if len(login.scramble) == 20 && (login.plugin == "" || login.plugin == "mysql_native_password") {
		cred.Challenge = &wire.Challenge{Scheme: "mysql-native", Challenge: hex.EncodeToString(nonce),
			Response: hex.EncodeToString(login.scramble)}
	}
	peer := h.peer
	if !cv.research {
		cv.write(mysqlErr(2, 1045, "28000", fmt.Sprintf("Access denied for user '%s'@'%s' (using password: %s)",
			printable([]byte(login.user), 64), peer, map[bool]string{true: "YES", false: "NO"}[len(login.scramble) > 0])))
		return finish()
	}
	s.loggedIn = true
	if cv.write(mysqlOK(2)) != nil {
		return finish()
	}
	for {
		_, q, err := readMySQL(cv)
		if err != nil || len(q) == 0 {
			return finish()
		}
		switch q[0] {
		case 1: // COM_QUIT
			return finish()
		case 3: // COM_QUERY
			query := string(q[1:])
			s.command(query)
			if strings.Contains(strings.ToLower(query), "into outfile") || strings.Contains(strings.ToLower(query), "load_file") {
				s.exploit = "mysql-file-access"
			}
			if cv.write(mysqlAnswer(query, cv.persona())) != nil {
				return finish()
			}
		case 0x0e: // COM_PING
			if cv.write(mysqlOK(1)) != nil {
				return finish()
			}
		default:
			if cv.write(mysqlErr(1, 1047, "08S01", "Unknown command")) != nil {
				return finish()
			}
		}
	}
}

// mysqlAnswer answers a query the way an unremarkable server would: a few
// read-only queries get rows, everything else is denied.
func mysqlAnswer(query string, p *Persona) []byte {
	q := strings.ToLower(strings.TrimSpace(strings.TrimRight(query, "; ")))
	switch {
	case strings.Contains(q, "@@version") || strings.Contains(q, "version()"):
		return mysqlRows("@@version", p.MySQL)
	case q == "show databases":
		return mysqlRows("Database", "information_schema", "mysql", "performance_schema", "sys", "crm", "billing")
	case strings.HasPrefix(q, "select user()") || strings.HasPrefix(q, "select current_user"):
		return mysqlRows("user()", "app@%")
	case strings.HasPrefix(q, "select database()"):
		return mysqlRows("database()", "crm")
	case strings.HasPrefix(q, "set ") || strings.HasPrefix(q, "use "):
		return mysqlOK(1)
	}
	return mysqlErr(1, 1142, "42000", "command denied to user 'app'@'%'")
}

func mysqlRows(column string, values ...string) []byte {
	seq := byte(1)
	out := mysqlPacket(seq, []byte{1})
	str := func(s string) []byte { return append([]byte{byte(len(s))}, s...) }
	def := append(append(append(append(str("def"), str("")...), str("")...), str("")...), str(column)...)
	def = append(def, str(column)...)
	def = append(def, 0x0c, 0x21, 0, 0, 1, 0, 0xfd, 0, 0, 0, 0, 0)
	seq++
	out = append(out, mysqlPacket(seq, def)...)
	seq++
	out = append(out, mysqlPacket(seq, []byte{0xfe, 0, 0, 2, 0})...)
	for _, v := range values {
		seq++
		out = append(out, mysqlPacket(seq, str(v))...)
	}
	seq++
	return append(out, mysqlPacket(seq, []byte{0xfe, 0, 0, 2, 0})...)
}
