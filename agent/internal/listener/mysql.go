package listener

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- MySQL's own RSA padding
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The MySQL decoy (port 3306): a v10 handshake as the version it claims sends
// it, the client's HandshakeResponse read (user, database, its connect
// attributes, the scramble for the manager to test), and ER_ACCESS_DENIED.
// With research capture the sign-in is accepted and a few queries are
// answered, so a scanner shows its next step.
//
// MySQL 8 and later offers TLS with the certificate a new server makes itself,
// and caching_sha2_password: the client sends a SHA-256 scramble, the server
// asks for the password itself (full authentication, as for every account it
// has no cached entry for), and the client sends it in clear over TLS or
// encrypted with the server's RSA key. MariaDB and older MySQL offer
// mysql_native_password and no TLS. A client that starts with another method
// is switched to the one offered.
//
// The version is the listener's banner when that is one ("8.4.3"), else the
// persona's.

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

const (
	mysqlNative = "mysql_native_password"
	mysqlSHA2   = "caching_sha2_password"

	mysqlSSL          = 1 << 11 // CLIENT_SSL
	mysqlPluginAuth   = 1 << 19 // CLIENT_PLUGIN_AUTH
	mysqlDeprecateEOF = 1 << 24 // CLIENT_DEPRECATE_EOF
	mysqlQueryAttrs   = 1 << 27 // CLIENT_QUERY_ATTRIBUTES

	mariaExtended = 1 << 3 // MARIADB_CLIENT_EXTENDED_METADATA: a type string in each column
	mariaCached   = 1 << 4 // MARIADB_CLIENT_CACHE_METADATA: whether the columns follow
)

// mysqlVersion is what a listener's banner may set as the server version.
var mysqlVersion = regexp.MustCompile(`^\d{1,2}\.\d{1,2}\.\d{1,3}[A-Za-z0-9.+~_-]{0,48}$`)

// mysqlServer is the server a connection meets.
type mysqlServer struct {
	version string // as SELECT VERSION() answers
	maria   bool
	plugin  string
}

func mysqlServerOf(banner string, p *Persona) mysqlServer {
	v := p.MySQL
	if mysqlVersion.MatchString(banner) {
		v = banner
	}
	s := mysqlServer{version: v, maria: strings.Contains(v, "MariaDB"), plugin: mysqlNative}
	major, _, _ := strings.Cut(v, ".")
	if n, _ := strconv.Atoi(major); n >= 8 && !s.maria {
		s.plugin = mysqlSHA2
	}
	return s
}

// greeting is the version in the handshake: MariaDB 10 puts 5.5.5- in front of
// its own, for old replication clients.
func (s mysqlServer) greeting() string {
	if s.maria && strings.HasPrefix(s.version, "10.") {
		return "5.5.5-" + s.version
	}
	return s.version
}

// mysqlConns numbers the connections of this run, as a server's thread ids do.
var mysqlConns atomic.Uint32

func (s mysqlServer) handshake(nonce []byte, p *Persona) []byte {
	b := []byte{10}
	b = append(b, s.greeting()+"\x00"...)
	b = binary.LittleEndian.AppendUint32(b, uint32(8+p.Seed%90000)+mysqlConns.Add(1)) // the connection id
	b = append(b, nonce[:8]...)
	b = append(b, 0)
	caps, charset, extended := uint32(0xdfffffff), byte(255), uint32(0) // utf8mb4
	if s.maria {
		caps, charset, extended = 0x81fff7fe, 45, 0x1d // MariaDB's own capabilities follow
	} else if s.plugin != mysqlSHA2 {
		caps &^= mysqlSSL
	}
	b = binary.LittleEndian.AppendUint16(b, uint16(caps))
	b = append(b, charset)
	b = binary.LittleEndian.AppendUint16(b, 2) // autocommit
	b = binary.LittleEndian.AppendUint16(b, uint16(caps>>16))
	b = append(b, 21)
	b = append(b, make([]byte, 6)...)
	b = binary.LittleEndian.AppendUint32(b, extended)
	b = append(b, nonce[8:]...)
	b = append(b, 0)
	return append(b, s.plugin+"\x00"...)
}

// mysqlNonce is a scramble: 20 bytes, printable and never NUL, as servers send.
func mysqlNonce() []byte {
	nonce := make([]byte, 20)
	rand.Read(nonce)
	for i := range nonce {
		nonce[i] = 0x21 + nonce[i]%0x5e
	}
	return nonce
}

func mysqlErr(seq byte, code uint16, state, message string) []byte {
	b := []byte{0xff}
	b = binary.LittleEndian.AppendUint16(b, code)
	b = append(b, '#')
	b = append(b, state...)
	return mysqlPacket(seq, append(b, message...))
}

// mysqlDone is an OK that says how many rows a statement changed.
func mysqlDone(seq byte, n int) []byte {
	if n > 250 {
		n = 250
	}
	return mysqlPacket(seq, []byte{0, byte(n), 0, 2, 0, 0, 0})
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
	maria            uint32 // MariaDB's own capabilities, from a client of its
	attrs            map[string]string
}

func parseMySQLLogin(b []byte) (mysqlLogin, bool) {
	var l mysqlLogin
	if len(b) < 32 {
		return l, false
	}
	l.caps = binary.LittleEndian.Uint32(b)
	if l.caps&1 == 0 { // CLIENT_MYSQL, which MariaDB's clients leave out
		l.maria = binary.LittleEndian.Uint32(b[28:])
	}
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

// mysqlChallenge is the scramble a client answered nonce with, for the manager
// to test against the passwords it planted; nil when it is of neither method.
func mysqlChallenge(plugin string, nonce, scramble []byte) *wire.Challenge {
	scheme := ""
	switch {
	case len(scramble) == 20 && (plugin == "" || plugin == mysqlNative):
		scheme = "mysql-native"
	case len(scramble) == 32 && plugin == mysqlSHA2:
		scheme = "mysql-sha2"
	default:
		return nil
	}
	return &wire.Challenge{Scheme: scheme, Challenge: hex.EncodeToString(nonce), Response: hex.EncodeToString(scramble)}
}

// mysqlFull asks for the password itself, as MySQL 8 does for an account it has
// no cached entry for, and returns it (nil when the client gives up, which one
// without TLS or the server's key does). seq is the client's last.
func mysqlFull(cv *conv, seq *byte, nonce []byte, secure bool) []byte {
	if cv.write(mysqlPacket(*seq+1, []byte{1, 4})) != nil { // perform_full_authentication
		return nil
	}
	next, b, err := readMySQL(cv)
	if err != nil {
		return nil
	}
	*seq = next
	if secure {
		return bytes.TrimSuffix(b, []byte{0})
	}
	if len(b) != 1 || b[0] != 2 { // request_public_key
		return nil
	}
	key, err := mysqlKey(cv.persona())
	if err != nil {
		return nil
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if cv.write(mysqlPacket(*seq+1, append([]byte{1}, pemKey...))) != nil {
		return nil
	}
	if next, b, err = readMySQL(cv); err != nil {
		return nil
	}
	*seq = next
	secret, err := rsa.DecryptOAEP(sha1.New(), nil, key, b, nil) // #nosec G401 -- MySQL's own padding
	if err != nil {
		return nil
	}
	for i := range secret {
		secret[i] ^= nonce[i%len(nonce)]
	}
	return bytes.TrimSuffix(secret, []byte{0})
}

func serveMySQL(cv *conv, h hit) *wire.Detail {
	nonce := mysqlNonce()
	server := mysqlServerOf(h.p.listener.Banner, cv.persona())
	var cred *wire.Credential
	var s session
	f := map[string]string{}
	tool := ""
	finish := func() *wire.Detail {
		d := cv.detail(facts("client", f["client"], "client_version", f["client_version"], "os", f["os"],
			"program", f["program"], "database", f["database"], "plugin", f["plugin"], "tls", f["tls"]), tool)
		d.Credential, d.Session = cred, s.wire()
		return d
	}
	if cv.write(mysqlPacket(0, server.handshake(nonce, cv.persona()))) != nil {
		return finish()
	}
	seq, body, err := readMySQL(cv)
	if err != nil {
		return finish()
	}
	secure := false
	if server.plugin == mysqlSHA2 && len(body) == 32 && binary.LittleEndian.Uint32(body)&mysqlSSL != 0 { // SSLRequest
		config, err := mysqlTLS(server.version, cv.persona())
		if err != nil {
			return finish()
		}
		tc := tls.Server(&countingConn{Conn: &buffered{Conn: cv.c, r: cv.r}, cv: cv}, config)
		if tc.Handshake() != nil {
			f["tls"] = "handshake failed"
			return finish()
		}
		secure, f["tls"] = true, tls.VersionName(tc.ConnectionState().Version)
		cv.swapRaw(tc)
		if seq, body, err = readMySQL(cv); err != nil {
			return finish()
		}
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
	cred.Challenge = mysqlChallenge(login.plugin, nonce, login.scramble)
	given := len(login.scramble) > 0
	if login.plugin != server.plugin && login.caps&mysqlPluginAuth != 0 {
		// AuthSwitchRequest: the account signs in with the method offered.
		nonce = mysqlNonce()
		ask := append([]byte{0xfe}, server.plugin+"\x00"...)
		if cv.write(mysqlPacket(seq+1, append(append(ask, nonce...), 0))) != nil {
			return finish()
		}
		if seq, body, err = readMySQL(cv); err != nil {
			return finish()
		}
		given = len(bytes.Trim(body, "\x00")) > 0
		if c := mysqlChallenge(server.plugin, nonce, body); c != nil {
			cred.Challenge = c
		}
	}
	var clear []byte // the password, when the client sent it
	if server.plugin == mysqlSHA2 && given && (secure || !cv.research) {
		if secret := mysqlFull(cv, &seq, nonce, secure); len(secret) > 0 {
			withSecret(cred, secret)
			clear = secret
		} else {
			return finish() // It hung up, as a client that cannot send its password does.
		}
	} else if server.plugin == mysqlSHA2 && given {
		// Asking would lose a client that has neither TLS nor the key.
		if cv.write(mysqlPacket(seq+1, []byte{1, 3})) != nil { // fast_auth_success
			return finish()
		}
		seq++
	}
	peer := h.peer
	seen := h.visitor()
	// Of a scrambled password nobody here can say whether it is the right one.
	if !cv.research || (clear != nil || !given) && !h.admits(seen, login.user, string(clear)) {
		cv.write(mysqlErr(seq+1, 1045, "28000", fmt.Sprintf("Access denied for user '%s'@'%s' (using password: %s)",
			printable([]byte(login.user), 64), peer, map[bool]string{true: "YES", false: "NO"}[given])))
		return finish()
	}
	if clear != nil {
		h.arrived(login.user, string(clear), finish)
	} else if given && h.hasDoors() {
		h.emitAt(time.Now(), nil, "connect", "accepted", finish()) // The manager can say, and should not wait.
	}
	s.loggedIn = true
	if cv.write(mysqlOK(seq+1)) != nil {
		return finish()
	}
	account := printable([]byte(login.user), 64) + "@" + peer
	style := mysqlStyle{noEOF: login.caps&mysqlDeprecateEOF != 0}
	if server.maria {
		style.extended, style.cached = login.maria&mariaExtended != 0, login.maria&mariaCached != 0
	}
	var prepared []string
	for {
		_, q, err := readMySQL(cv)
		if err != nil || len(q) == 0 {
			return finish()
		}
		switch q[0] {
		case 1: // COM_QUIT
			return finish()
		case 3: // COM_QUERY
			query := string(mysqlQuery(q[1:], login.caps))
			mysqlSeen(&s, query)
			if cv.write(mysqlAnswer(query, server.version, account, login.db, style, cv.persona(), seen)) != nil {
				return finish()
			}
		case 2: // COM_INIT_DB
			login.db = string(q[1:])
			s.command("USE " + login.db)
			if cv.write(mysqlOK(1)) != nil {
				return finish()
			}
		case 0x16: // COM_STMT_PREPARE
			query := string(q[1:])
			mysqlSeen(&s, query)
			if len(prepared) < 64 {
				prepared = append(prepared, query)
			}
			answer := mysqlOK(1)
			if low := strings.ToLower(strings.TrimSpace(query)); strings.HasPrefix(low, "select") || strings.HasPrefix(low, "show") { // The rest is done when it is executed.
				answer = mysqlAnswer(query, server.version, account, login.db, style, cv.persona(), seen)
			}
			if cv.write(mysqlPrepared(len(prepared), query, answer, style)) != nil {
				return finish()
			}
		case 0x17: // COM_STMT_EXECUTE
			id := 0
			if len(q) >= 5 {
				id = int(binary.LittleEndian.Uint32(q[1:]))
			}
			answer := mysqlErr(1, 1243, "HY000", "Unknown prepared statement handler ("+strconv.Itoa(id)+") given to mysqld_stmt_execute")
			if id >= 1 && id <= len(prepared) {
				answer = mysqlBinary(mysqlAnswer(mysqlGiven(prepared[id-1], q), server.version, account, login.db, style, cv.persona(), seen), style)
			}
			if cv.write(answer) != nil {
				return finish()
			}
		case 0x18, 0x19: // COM_STMT_SEND_LONG_DATA, COM_STMT_CLOSE: a server says nothing.
		case 0x0e, 0x1a, 0x1b, 0x1f: // COM_PING, COM_STMT_RESET, COM_SET_OPTION, COM_RESET_CONNECTION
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

// mysqlSeen records a statement, and the attack it is.
func mysqlSeen(s *session, query string) {
	s.command(query)
	for _, u := range urlsIn(query) {
		s.url(u)
	}
	low := strings.Join(strings.Fields(strings.ToLower(query)), " ")
	for _, sign := range []string{"into outfile", "into dumpfile", "load_file", "load data infile", "load data local infile"} {
		if strings.Contains(low, sign) {
			s.exploit = "mysql-file-access"
		}
	}
	if strings.Contains(low, "function") && strings.Contains(low, " soname ") { // A library written before, now loaded.
		s.exploit = "mysql-file-access"
	}
}

// mysqlPackets splits what a query is answered with.
func mysqlPackets(b []byte) (out [][]byte) {
	for len(b) >= 4 {
		n := 4 + (int(b[0]) | int(b[1])<<8 | int(b[2])<<16)
		if n > len(b) {
			break
		}
		out, b = append(out, b[4:n]), b[n:]
	}
	return
}

// mysqlPrepared answers a prepare: the statement's number, how many columns
// and parameters it has, and what they are. answer is what the query itself
// gets; an error is one at once.
func mysqlPrepared(id int, query string, answer []byte, style mysqlStyle) []byte {
	parts := mysqlPackets(answer)
	if len(parts) == 0 || parts[0][0] == 0xff {
		return answer
	}
	columns, takes := int(parts[0][0]), mysqlTakes(query)
	head := binary.LittleEndian.AppendUint32([]byte{0}, uint32(id))
	head = append(head, byte(columns), 0, byte(takes), 0, 0, 0, 0)
	seq := byte(1)
	out := mysqlPacket(seq, head)
	add := func(body []byte) {
		seq++
		out = append(out, mysqlPacket(seq, body)...)
	}
	eof := func() {
		if !style.noEOF {
			add([]byte{0xfe, 0, 0, 2, 0})
		}
	}
	for range takes {
		add([]byte{3, 'd', 'e', 'f', 0, 0, 0, 1, '?', 0, 0x0c, 0x3f, 0, 0, 0, 0, 0, 0xfd, 0x80, 0, 0, 0, 0})
	}
	if takes > 0 {
		eof()
	}
	if columns > 0 {
		for i := range columns {
			add(parts[1+i])
		}
		eof()
	}
	return out
}

// mysqlBinary is a result as an executed statement gets it: the rows start
// with a zero and say which values are NULL.
func mysqlBinary(answer []byte, style mysqlStyle) []byte {
	parts := mysqlPackets(answer)
	if len(parts) == 0 || parts[0][0] == 0xff || parts[0][0] == 0 {
		return answer
	}
	columns := int(parts[0][0])
	first := 1 + columns // past the count and the columns
	if !style.noEOF {
		first++
	}
	var out []byte
	for i, p := range parts {
		if i >= first && i < len(parts)-1 {
			head := make([]byte, 1+(columns+9)/8)
			var values []byte
			for k := 0; k < columns && len(p) > 0; k++ {
				if p[0] == 0xfb {
					head[1+(k+2)/8] |= 1 << ((k + 2) % 8)
					p = p[1:]
					continue
				}
				n := min(1+int(p[0]), len(p))
				values, p = append(values, p[:n]...), p[n:]
			}
			p = append(head, values...)
		}
		out = append(out, mysqlPacket(byte(i+1), p)...)
	}
	return out
}

// mysqlQuery is a COM_QUERY's text. A client that sends query attributes, as
// MySQL 8's do, puts how many there are and how many sets of them in front of
// it, 0 and 1 when it has none.
func mysqlQuery(b []byte, caps uint32) []byte {
	if caps&mysqlQueryAttrs == 0 || len(b) < 2 || b[0] != 0 || b[1] != 1 {
		return b
	}
	return b[2:]
}

// buffered reads what a bufio.Reader already took off a connection first.
type buffered struct {
	net.Conn
	r *bufio.Reader
}

func (b *buffered) Read(p []byte) (int, error) { return b.r.Read(p) }

// mysqlAnswer answers a query the way an unremarkable server would: a few
// read-only queries get rows, everything else is denied to the account that
// signed in.
func mysqlAnswer(query, version, account, db string, style mysqlStyle, p *Persona, seen *visitor) []byte {
	q := strings.ToLower(strings.TrimSpace(strings.TrimRight(query, "; ")))
	column := printable([]byte(strings.TrimSpace(query)), 64)
	if len(q) >= 6 && strings.HasPrefix(q, "select") {
		column = strings.TrimSpace(strings.SplitN(column[6:], " limit ", 2)[0])
	}
	switch {
	case strings.Contains(q, "@@version_comment"):
		comment := "MySQL Community Server - GPL"
		if strings.Contains(version, "MariaDB") {
			comment = "mariadb.org binary distribution"
		} else if i := strings.Index(version, "ubuntu"); i > 0 {
			comment = "(Ubuntu)"
		}
		return mysqlRows(style, column, comment)
	case strings.Contains(q, "@@version") || strings.Contains(q, "version()"):
		return mysqlRows(style, column, version)
	case q == "show databases":
		names := append([]string{"information_schema", "mysql", "performance_schema", "sys"}, p.DBs[:]...)
		sort.Strings(names)
		return mysqlRows(style, "Database", names...)
	case strings.HasPrefix(q, "select user()") || strings.HasPrefix(q, "select current_user"):
		return mysqlRows(style, column, account)
	case strings.HasPrefix(q, "select database()"):
		if db == "" {
			return mysqlRows(style, column, sqlNull)
		}
		return mysqlRows(style, column, printable([]byte(db), 64))
	case strings.HasPrefix(q, "set ") || strings.HasPrefix(q, "use "):
		return mysqlOK(1)
	}
	if out := mysqlTables(query, q, db, style, p, seen); out != nil {
		return out
	}
	user, host, _ := strings.Cut(account, "@")
	verb := strings.ToUpper(firstOf(strings.Fields(q)...))
	return mysqlErr(1, 1142, "42000", fmt.Sprintf("%s command denied to user '%s'@'%s'", printable([]byte(verb), 20), user, host))
}

// mysqlTables answers what is about the application's tables (heldsql.go); nil
// for anything else.
func mysqlTables(query, low, db string, style mysqlStyle, p *Persona, seen *visitor) []byte {
	seen.mu.Lock()
	defer seen.mu.Unlock()
	store := seen.sqlStore(p)
	f := strings.Fields(low)
	if len(f) == 0 {
		return nil
	}
	in := db
	if i := strings.Index(low, " from "); i > 0 || strings.HasPrefix(low, "show ") {
		if at := strings.Fields(low[max(i, 0):]); len(at) > 1 {
			if d, _, ok := strings.Cut(strings.ReplaceAll(at[1], "`", ""), "."); ok {
				in = d
			} else if strings.HasPrefix(low, "show tables") && i > 0 {
				in = strings.Trim(at[1], "`;")
			}
		}
	}
	empty := !strings.EqualFold(in, p.DBs[0])
	switch {
	case strings.HasPrefix(low, "show tables") || strings.HasPrefix(low, "show full tables"):
		if in == "" {
			return mysqlErr(1, 1046, "3D000", "No database selected")
		}
		names := store.names()
		if empty {
			names = nil
		}
		return mysqlRows(style, "Tables_in_"+printable([]byte(in), 64), names...)
	case (f[0] == "describe" || f[0] == "desc" || strings.HasPrefix(low, "show columns from")) && len(f) > 1:
		name := sqlName(f[len(f)-1])
		if t := store.table(name); t != nil && !empty {
			var rows [][]string
			for i, c := range t.columns {
				row := []string{c, "varchar(255)", "YES", "", sqlNull, ""}
				if i == 0 && c == "id" {
					row = []string{c, "int", "NO", "PRI", sqlNull, "auto_increment"}
				}
				rows = append(rows, row)
			}
			return mysqlTable(style, []string{"Field", "Type", "Null", "Key", "Default", "Extra"}, rows)
		}
		return mysqlErr(1, 1146, "42S02", fmt.Sprintf("Table '%s.%s' doesn't exist", printable([]byte(in), 64), name))
	}
	if in == "" && strings.Contains(low, " from ") || in == "" && f[0] != "select" && slices.Contains([]string{"create", "insert", "drop", "delete", "update", "truncate"}, f[0]) {
		return mysqlErr(1, 1046, "3D000", "No database selected")
	}
	if empty && in != "" && strings.Contains(low, " from ") {
		return nil
	}
	a, ok := store.run(query)
	switch {
	case !ok:
		return nil
	case a.missing != "":
		return mysqlErr(1, 1146, "42S02", fmt.Sprintf("Table '%s.%s' doesn't exist", printable([]byte(in), 64), a.missing))
	case a.exists != "":
		return mysqlErr(1, 1050, "42S01", "Table '"+a.exists+"' already exists")
	case a.column != "":
		return mysqlErr(1, 1054, "42S22", "Unknown column '"+a.column+"' in 'field list'")
	case a.verb == "SELECT":
		if len(a.columns) > 0 && a.columns[0] == "?column?" {
			for i, part := range sqlParts(strings.TrimSpace(strings.TrimRight(query, "; "))[6:]) {
				a.columns[i] = clip(strings.Trim(part, "'"), 64)
			}
		}
		return mysqlTable(style, a.columns, a.rows)
	}
	return mysqlDone(1, a.n)
}

// mysqlTakes is how many values a statement is given when it is executed.
func mysqlTakes(query string) int { return min(strings.Count(query, "?"), 100) }

// mysqlGiven puts the values of an execute into its statement: after the
// number, the flags and a count come which are NULL, their types, and they.
func mysqlGiven(query string, q []byte) string {
	n := mysqlTakes(query)
	at := 10 + (n+7)/8
	if n == 0 || len(q) < at+1+2*n || q[at] != 1 {
		return query
	}
	nulls, types, b := q[10:at], q[at+1:at+1+2*n], q[at+1+2*n:]
	var out strings.Builder
	rest := query
	for i := range n {
		before, after, _ := strings.Cut(rest, "?")
		out.WriteString(before)
		rest = after
		text := "NULL"
		if nulls[i/8]&(1<<(i%8)) == 0 {
			size := map[byte]int{1: 1, 2: 2, 13: 2, 3: 4, 9: 4, 8: 8, 4: 4, 5: 8}[types[2*i]]
			switch {
			case size > 0 && len(b) >= size:
				var raw [8]byte
				copy(raw[:], b[:size])
				v := binary.LittleEndian.Uint64(raw[:])
				switch text = strconv.FormatInt(int64(v<<(64-8*size))>>(64-8*size), 10); types[2*i] {
				case 4:
					text = strconv.FormatFloat(float64(math.Float32frombits(uint32(v))), 'g', -1, 32)
				case 5:
					text = strconv.FormatFloat(math.Float64frombits(v), 'g', -1, 64)
				}
				b = b[size:]
			case size == 0 && types[2*i] != 6 && len(b) > 0:
				length, skip := int(b[0]), 1
				if b[0] == 0xfc && len(b) >= 3 {
					length, skip = int(b[1])|int(b[2])<<8, 3
				}
				end := min(skip+length, len(b))
				text, b = "'"+strings.ReplaceAll(string(b[skip:end]), "'", "''")+"'", b[end:]
			}
		}
		out.WriteString(text)
	}
	return out.String() + rest
}

// mysqlStyle is how a client agreed to read a result. noEOF, which every
// current one asks for, is no EOF packet after the columns, and an OK packet
// under the EOF's header at the end.
type mysqlStyle struct{ noEOF, extended, cached bool }

// mysqlRows is a result of one text column.
func mysqlRows(style mysqlStyle, column string, values ...string) []byte {
	rows := make([][]string, len(values))
	for i, v := range values {
		rows[i] = []string{v}
	}
	return mysqlTable(style, []string{column}, rows)
}

// mysqlTable is a result of text columns, of at most 250 characters each.
func mysqlTable(style mysqlStyle, columns []string, rows [][]string) []byte {
	seq := byte(1)
	count := []byte{byte(len(columns))}
	if style.cached {
		count = append(count, 1) // The columns follow.
	}
	out := mysqlPacket(seq, count)
	add := func(body []byte) {
		seq++
		out = append(out, mysqlPacket(seq, body)...)
	}
	str := func(s string) []byte { s = clip(s, 250); return append([]byte{byte(len(s))}, s...) }
	for _, column := range columns {
		def := bytes.Join([][]byte{str("def"), str(""), str(""), str(""), str(column), str("")}, nil)
		if style.extended {
			def = append(def, 0)
		}
		add(append(def, 0x0c, 0xff, 0, 0, 1, 0, 0, 0xfd, 0, 0, 0, 0, 0))
	}
	if !style.noEOF {
		add([]byte{0xfe, 0, 0, 2, 0})
	}
	for _, row := range rows {
		var body []byte
		for _, v := range row {
			if v == sqlNull {
				body = append(body, 0xfb)
			} else {
				body = append(body, str(v)...)
			}
		}
		add(body)
	}
	if style.noEOF {
		add([]byte{0xfe, 0, 0, 2, 0, 0, 0})
	} else {
		add([]byte{0xfe, 0, 0, 2, 0})
	}
	return out
}

// mysqlTLS is the certificate MySQL 8 makes itself at its first start: an RSA
// key, named for the version, issued by a CA made with it, good for ten years.
func mysqlTLS(version string, p *Persona) (*tls.Config, error) {
	release, _, _ := strings.Cut(version, "-")
	k, err := keep(p.owner("mysql|"+release), func() ([][]byte, crypto.Signer, error) {
		ca, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, nil, err
		}
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, nil, err
		}
		from := time.Now().AddDate(0, 0, -30-p.UptimeDays).Add(-time.Duration(p.Seed%86400) * time.Second).Truncate(time.Second)
		name := "MySQL_Server_" + release + "_Auto_Generated_"
		issuer := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + "CA_Certificate"},
			IsCA: true, BasicConstraintsValid: true}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name + "Server_Certificate"},
			NotBefore: from, NotAfter: from.AddDate(0, 0, 3650), BasicConstraintsValid: true}
		der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, &key.PublicKey, ca)
		return [][]byte{der}, key, err
	})
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{certOf(k)}, MinVersion: tls.VersionTLS12}, nil
}

// mysqlKey is the RSA key caching_sha2_password sends a client that has no TLS.
func mysqlKey(p *Persona) (*rsa.PrivateKey, error) {
	k, err := keep(p.owner("mysql/key"), func() ([][]byte, crypto.Signer, error) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		return nil, key, err
	})
	if err != nil {
		return nil, err
	}
	key, ok := k.key.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA key")
	}
	return key, nil
}

// warmMySQL makes the certificate before the first client asks for it: an RSA
// key takes long enough to make for the first answer to be late.
func warmMySQL(banner string, p *Persona) {
	if s := mysqlServerOf(banner, p); s.plugin == mysqlSHA2 {
		mysqlTLS(s.version, p)
		mysqlKey(p)
	}
}
