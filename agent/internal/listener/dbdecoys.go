package listener

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// --- PostgreSQL (port 5432) -------------------------------------------------------------------------------------
//
// The decoy asks for the password in clear (AuthenticationCleartextPassword),
// which every client sends when asked, and refuses it. With research capture
// it lets the client in and answers simple queries, recording each: COPY
// ... FROM PROGRAM and server-side file functions are the known attacks.

const (
	pgSSLRequest = 80877103
	pgGSSRequest = 80877104
	pgCancel     = 80877102
	pgProtocol3  = 196608
)

func servePostgres(cv *conv, h hit) *wire.Detail {
	seen := h.visitor()
	var cred *wire.Credential
	var s session
	params := map[string]string{}
	var keys []string
	finish := func() *wire.Detail {
		d := cv.detail(facts("database", params["database"], "application_name", params["application_name"],
			"client_encoding", params["client_encoding"]), fingerprint("postgres", strings.Join(keys, ","), params["application_name"]))
		d.Credential, d.Session = cred, s.wire()
		return d
	}
	for i := 0; ; i++ {
		if i == 3 || cv.round() != nil {
			return finish()
		}
		head, err := cv.read(8)
		if err != nil {
			return finish()
		}
		size, code := binary.BigEndian.Uint32(head), binary.BigEndian.Uint32(head[4:])
		if size < 8 || size > 10000 {
			return finish()
		}
		body, err := cv.read(int(size) - 8)
		if err != nil {
			return finish()
		}
		if code == pgSSLRequest || code == pgGSSRequest {
			if cv.write([]byte("N")) != nil {
				return finish()
			}
			continue
		}
		if code != pgProtocol3 {
			cv.writeRaw(pgError("FATAL", "0A000", fmt.Sprintf("unsupported frontend protocol %d.%d: server supports 3.0 to 3.0", code>>16, code&0xffff)))
			return finish()
		}
		parts := strings.Split(string(body), "\x00")
		for j := 0; j+1 < len(parts) && len(keys) < 16; j += 2 {
			if parts[j] == "" {
				break
			}
			params[parts[j]] = printable([]byte(parts[j+1]), 120)
			keys = append(keys, printable([]byte(parts[j]), 32))
		}
		break
	}
	if cv.write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 3}) != nil { // AuthenticationCleartextPassword
		return finish()
	}
	typ, payload, err := readPGMessage(cv)
	if err != nil || typ != 'p' {
		return finish()
	}
	cred = protoCredential("postgres", params["user"], []byte(strings.TrimRight(string(payload), "\x00")))
	pass := strings.TrimRight(string(payload), "\x00")
	if !cv.research || !h.admits(seen, params["user"], pass) {
		cv.write(pgError("FATAL", "28P01", fmt.Sprintf(`password authentication failed for user "%s"`, printable([]byte(params["user"]), 63))))
		return finish()
	}
	h.arrived(params["user"], pass, finish)
	s.loggedIn = true
	out := []byte{'R', 0, 0, 0, 8, 0, 0, 0, 0} // AuthenticationOk
	for _, kv := range [][2]string{{"server_version", cv.persona().pgVersion()}, {"server_encoding", "UTF8"},
		{"client_encoding", "UTF8"}, {"DateStyle", "ISO, MDY"}, {"integer_datetimes", "on"}, {"is_superuser", "on"},
		{"session_authorization", params["user"]}, {"standard_conforming_strings", "on"}, {"TimeZone", "Etc/UTC"}} {
		out = append(out, pgMessage('S', []byte(kv[0]+"\x00"+kv[1]+"\x00"))...)
	}
	key := make([]byte, 4)
	rand.Read(key)
	backend := cv.persona().PIDs[1] + 1200 + int(time.Now().Unix()/7%20000) + int(key[0]%7)
	out = append(out, pgMessage('K', append(binary.BigEndian.AppendUint32(nil, uint32(backend)), key...))...)
	out = append(out, pgMessage('Z', []byte("I"))...)
	if cv.write(out) != nil {
		return finish()
	}
	statements, portals := map[string]string{}, map[string]*pgResult{}
	answer := func(sql string) pgResult { return pgRun(sql, params, cv.persona(), seen) }
	wrong := false
	cv.maxRound *= 5 // A prepared statement is five messages.
	for cv.round() == nil {
		typ, payload, err := readPGMessage(cv)
		if err != nil || typ == 'X' {
			return finish()
		}
		if wrong && typ != 'S' { // After an error a server takes nothing up to the next Sync.
			continue
		}
		var reply []byte
		sql, asked := "", false
		switch typ {
		case 'Q':
			sql, asked = strings.TrimRight(string(payload), "\x00"), true
		case 'P': // Parse: a name, the statement, the types of its parameters.
			if parts := strings.SplitN(string(payload), "\x00", 3); len(parts) == 3 && len(statements) < 64 {
				sql, asked = parts[1], true
				statements[parts[0]] = sql
				reply = pgMessage('1', nil)
			}
		case 'B': // Bind: a portal, the statement's name, its values.
			if parts := strings.SplitN(string(payload), "\x00", 3); len(parts) == 3 {
				if len(portals) < 64 {
					portals[clip(parts[0], 64)] = &pgResult{sql: pgGiven(statements[parts[1]], []byte(parts[2]))}
				}
				reply = pgMessage('2', nil)
			}
		case 'D': // Describe: S and a statement, or P and a portal.
			if name := strings.TrimRight(string(payload), "\x00"); name != "" && name[0] == 'S' {
				reply = pgDescribed(statements[name[1:]], answer)
			} else if name != "" {
				r := portals[name[1:]].once(answer)
				reply, wrong = r.columns, r.failed
			}
		case 'E': // Execute
			name, _, _ := strings.Cut(string(payload), "\x00")
			r := portals[name].once(answer)
			reply, wrong = r.rows, r.failed
		case 'C':
			reply = pgMessage('3', nil)
		case 'S':
			reply, wrong = pgMessage('Z', []byte("I")), false
		}
		if !asked {
			if len(reply) > 0 && cv.write(reply) != nil {
				return finish()
			}
			continue
		}
		s.command(sql)
		for _, u := range urlsIn(sql) {
			s.url(u)
		}
		low := strings.ToLower(sql)
		switch {
		case strings.Contains(low, "from program") || strings.Contains(low, "to program") ||
			(strings.Contains(low, "create") && strings.Contains(low, "function") && strings.Contains(low, "language c")):
			s.exploit = "postgres-command-exec"
		case s.exploit == "" && (strings.Contains(low, "pg_read_file") || strings.Contains(low, "pg_ls_dir") ||
			strings.Contains(low, "lo_import") || strings.Contains(low, "lo_export") || strings.Contains(low, "pg_read_binary_file")):
			s.exploit = "postgres-file-access"
		}
		if typ == 'Q' {
			reply = answer(sql).whole()
		}
		if cv.write(reply) != nil {
			return finish()
		}
	}
	return finish()
}

func readPGMessage(cv *conv) (byte, []byte, error) {
	head, err := cv.read(5)
	if err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint32(head[1:])
	if size < 4 || size > protoReadMax {
		return 0, nil, errLimit
	}
	body, err := cv.read(int(size) - 4)
	return head[0], body, err
}

func pgMessage(typ byte, body []byte) []byte {
	out := []byte{typ}
	out = binary.BigEndian.AppendUint32(out, uint32(len(body)+4))
	return append(out, body...)
}

// pgRaisedAt is where in its source PostgreSQL 16 raises an error: it says so
// in each, and nmap tells versions by it.
var pgRaisedAt = map[string]string{
	"0A000": "Fpostmaster.c\x00L2169\x00RProcessStartupPacket\x00",
	"28P01": "Fauth.c\x00L331\x00Rauth_failed\x00",
	"42P01": "Fparse_relation.c\x00L1449\x00RparserOpenTable\x00",
	"42703": "Fparse_relation.c\x00L3722\x00RerrorMissingColumn\x00",
	"42601": "Fscan.l\x00L1244\x00Rscanner_yyerror\x00",
}

func pgError(severity, code, message string) []byte {
	body := "S" + severity + "\x00V" + severity + "\x00C" + code + "\x00M" + message + "\x00" + pgRaisedAt[code] + "\x00"
	return pgMessage('E', []byte(body))
}

// --- MongoDB (port 27017) ---------------------------------------------------------------------------------------
//
// The decoy answers the handshake (hello, isMaster, buildInfo) as MongoDB
// 6.0 and asks for a sign-in for anything else; a SCRAM start names the user.
// With research capture it is an open server, as the ones ransom bots empty:
// databases and collections are listed and finds return a document. A find
// or an aggregate is the data dump; dropping, or writing a ransom note, is
// the wipe.

const (
	opReply = 1
	opQuery = 2004
	opMsg   = 2013
)

func serveMongoDB(cv *conv, h hit) *wire.Detail {
	seen := h.visitor()
	var cred *wire.Credential
	var s session
	var cmds []string
	driver := ""
	finish := func() *wire.Detail {
		d := cv.detail(facts("commands", strings.Join(cmds, ","), "driver", driver), fingerprint("mongodb", driver, strings.Join(first3(cmds), ",")))
		d.Credential, d.Session = cred, s.wire()
		return d
	}
	last := uint32(cv.persona().Seed>>40) + uint32(time.Now().Unix()/11) // Its own count of messages, shared by all.
	answered := func() uint32 { last++; return last }
	for cv.round() == nil {
		head, err := cv.read(16)
		if err != nil {
			return finish()
		}
		size := int(binary.LittleEndian.Uint32(head))
		requestID, op := head[4:8], binary.LittleEndian.Uint32(head[12:])
		if size < 16 || size > protoReadMax {
			return finish()
		}
		body, err := cv.read(size - 16)
		if err != nil {
			return finish()
		}
		var doc []byte
		switch op {
		case opMsg:
			if len(body) < 5 || body[4] != 0 {
				return finish()
			}
			doc = body[5:]
		case opQuery:
			at := 4
			for at < len(body) && body[at] != 0 {
				at++
			}
			if at+9 > len(body) {
				return finish()
			}
			doc = body[at+9:]
		default:
			return finish()
		}
		fields := bsonFields(doc)
		if len(fields) == 0 {
			return finish()
		}
		if op == opMsg {
			fields = append(fields, mongoSections(doc)...)
		}
		name := fields[0].key
		if len(cmds) < 16 {
			cmds = append(cmds, printable([]byte(name), 32))
		}
		if c, ok := bsonGet(fields, "client"); ok {
			if d, ok := bsonGet(bsonFields(c.raw), "driver"); ok {
				if n, ok := bsonGet(bsonFields(d.raw), "name"); ok {
					driver = printable([]byte(n.str), 64)
				}
			}
		}
		reply := mongoOldWay(name)
		if op != opQuery || reply == nil {
			reply = mongoAnswer(cv, name, fields, &cred, &s, finish, seen)
		}
		var out []byte
		if op == opQuery {
			out = binary.LittleEndian.AppendUint32(nil, uint32(16+20+len(reply)))
			out = binary.LittleEndian.AppendUint32(out, answered())
			out = append(out, requestID...)
			out = binary.LittleEndian.AppendUint32(out, opReply)
			out = append(out, make([]byte, 16)...) // flags, cursor id, starting from
			out = binary.LittleEndian.AppendUint32(out, 1)
		} else {
			out = binary.LittleEndian.AppendUint32(nil, uint32(16+5+len(reply)))
			out = binary.LittleEndian.AppendUint32(out, answered())
			out = append(out, requestID...)
			out = binary.LittleEndian.AppendUint32(out, opMsg)
			out = append(out, 0, 0, 0, 0, 0)
		}
		if cv.write(append(out, reply...)) != nil {
			return finish()
		}
	}
	return finish()
}

func mongoAnswer(cv *conv, name string, fields []bsonField, cred **wire.Credential, s *session, detail func() *wire.Detail, seen *visitor) []byte {
	low := strings.ToLower(name)
	switch low {
	case "hello", "ismaster":
		return bsonDoc(
			bsonBool("ismaster", true), bsonBool("isWritablePrimary", true), bsonInt32("maxBsonObjectSize", 16777216),
			bsonInt32("maxMessageSizeBytes", 48000000), bsonInt32("maxWriteBatchSize", 100000),
			bsonDate("localTime", time.Now()), bsonInt32("logicalSessionTimeoutMinutes", 30),
			bsonInt32("connectionId", int32(40+cv.persona().Seed%9000)), bsonInt32("minWireVersion", 0),
			bsonInt32("maxWireVersion", mongoWire(cv.persona().Mongo)),
			bsonBool("readOnly", false), bsonDouble("ok", 1))
	case "buildinfo":
		return bsonDoc(bsonString("version", cv.persona().Mongo), bsonString("gitVersion", cv.persona().MongoGit),
			bsonInt32("bits", 64), bsonInt32("maxBsonObjectSize", 16777216), bsonDouble("ok", 1))
	case "ping":
		return bsonDoc(bsonDouble("ok", 1))
	case "saslstart", "authenticate":
		user := ""
		if p, ok := bsonGet(fields, "payload"); ok {
			if _, rest, ok := strings.Cut(string(p.raw), "n="); ok {
				user, _, _ = strings.Cut(rest, ",")
			}
		}
		if u, ok := bsonGet(fields, "user"); ok {
			user = u.str
		}
		cv.signIn(cred, protoCredential("mongodb", user, nil), detail)
		if !cv.research {
			return mongoError(18, "AuthenticationFailed", "Authentication failed.")
		}
		return mongoError(18, "AuthenticationFailed", "Authentication failed.")
	}
	if !cv.research {
		return mongoError(13, "Unauthorized", "command "+printable([]byte(name), 40)+" requires authentication")
	}
	s.loggedIn = true
	target := ""
	if v, ok := bsonGet(fields, name); ok {
		target = v.str
	}
	db := ""
	if v, ok := bsonGet(fields, "$db"); ok {
		db = v.str
	}
	s.command(strings.TrimSpace(name + " " + db + "." + target))
	coll := strings.ToLower(target)
	switch low {
	case "count", "countdocuments", "find", "aggregate", "getmore":
		if s.exploit == "" {
			s.exploit = "mongodb-data-dump"
		}
	case "dropdatabase", "drop", "delete":
		s.exploit = "mongodb-ransom"
	case "insert", "update":
		if strings.Contains(coll, "readme") || strings.Contains(coll, "warning") || strings.Contains(coll, "recover") ||
			strings.Contains(coll, "ransom") || strings.Contains(coll, "bitcoin") {
			s.exploit = "mongodb-ransom"
		}
	}
	return seen.mongoDoes(cv.persona(), low, db, target, fields)
}

// mongoCollections are what a database of p holds.
func mongoCollections(p *Persona, db string) []string {
	d := p.stream("mongodb/" + db)
	out := d.some(3+d.n(4), []string{"users", "customers", "invoices", "orders", "sessions", "products", "events", "logs", "payments", "tickets", "devices",
		"audit", "messages", "files", "settings", "tokens", "shipments"})
	sort.Strings(out)
	return out
}

// mongoOldWay is what a server since 5.1 says to a command that comes in the
// message of old: it takes only the greeting so. nil for that.
func mongoOldWay(name string) []byte {
	switch strings.ToLower(name) {
	case "hello", "ismaster", "_ismaster":
		return nil
	}
	return mongoError(352, "UnsupportedOpQueryCommand", "Unsupported OP_QUERY command: "+printable([]byte(name), 64)+
		". The client driver may require an upgrade. For more details see https://dochub.mongodb.org/core/legacy-opcode-removal")
}

func mongoError(code int32, codeName, msg string) []byte {
	return bsonDoc(bsonDouble("ok", 0), bsonString("errmsg", msg), bsonInt32("code", code), bsonString("codeName", codeName))
}

func mongoCursor(ns string, docs ...[]byte) []byte {
	return bsonDoc(bsonEmbedded("cursor", bsonDoc(bsonArray("firstBatch", docs...), bsonInt64("id", 0), bsonString("ns", ns))),
		bsonDouble("ok", 1))
}

// A minimal BSON: the elements the decoy writes, and the top-level fields of
// a command it reads.

type bsonField struct {
	key  string
	kind byte
	str  string // a string's value
	raw  []byte // an embedded document's or binary's bytes
}

func bsonFields(doc []byte) []bsonField {
	if len(doc) < 5 {
		return nil
	}
	size := int(binary.LittleEndian.Uint32(doc))
	if size > len(doc) || size < 5 {
		return nil
	}
	var out []bsonField
	for at := 4; at < size-1 && len(out) < 64; {
		kind := doc[at]
		at++
		end := at
		for end < size && doc[end] != 0 {
			end++
		}
		if end >= size {
			return out
		}
		f := bsonField{key: string(doc[at:end]), kind: kind}
		at = end + 1
		n := 0
		switch kind {
		case 0x01, 0x09, 0x11, 0x12: // double, date, timestamp, int64
			n = 8
		case 0x10: // int32
			n = 4
		case 0x08: // bool
			n = 1
		case 0x07: // object id
			n = 12
		case 0x0A: // null
		case 0x02, 0x0D, 0x0E: // string, code, symbol
			if at+4 > size {
				return out
			}
			l := int(binary.LittleEndian.Uint32(doc[at:]))
			if l < 1 || at+4+l > size {
				return out
			}
			f.str = string(doc[at+4 : at+4+l-1])
			n = 4 + l
		case 0x03, 0x04: // document, array
			if at+4 > size {
				return out
			}
			n = int(binary.LittleEndian.Uint32(doc[at:]))
			if n < 5 || at+n > size {
				return out
			}
			f.raw = doc[at : at+n]
		case 0x05: // binary
			if at+5 > size {
				return out
			}
			l := int(binary.LittleEndian.Uint32(doc[at:]))
			if l < 0 || at+5+l > size {
				return out
			}
			f.raw = doc[at+5 : at+5+l]
			n = 5 + l
		default:
			return append(out, f)
		}
		if at+n > size {
			return out
		}
		if f.raw == nil {
			f.raw = doc[at : at+n]
		}
		out = append(out, f)
		at += n
	}
	return out
}

// mongoSections are the documents a message carries beside its command, as
// drivers send those of an insert, each under its name as an array.
func mongoSections(b []byte) (out []bsonField) {
	skip := func(n int) bool {
		if n < 1 || n > len(b) {
			return false
		}
		b = b[n:]
		return true
	}
	if len(b) < 4 || !skip(int(binary.LittleEndian.Uint32(b))) {
		return nil
	}
	for len(b) > 5 && b[0] == 1 && len(out) < 4 {
		size := int(binary.LittleEndian.Uint32(b[1:]))
		if size < 5 || size > len(b)-1 {
			return out
		}
		name, docs, ok := strings.Cut(string(b[5:1+size]), "\x00")
		if !ok {
			return out
		}
		var all [][]byte
		for len(docs) >= 5 {
			n := int(binary.LittleEndian.Uint32([]byte(docs[:4])))
			if n < 5 || n > len(docs) {
				break
			}
			all, docs = append(all, []byte(docs[:n])), docs[n:]
		}
		array := bsonArray(name, all...)
		out = append(out, bsonField{key: name, kind: 0x04, raw: array[len(name)+2:]})
		if !skip(1 + size) {
			return out
		}
	}
	return out
}

func bsonGet(fields []bsonField, key string) (bsonField, bool) {
	for _, f := range fields {
		if strings.EqualFold(f.key, key) {
			return f, true
		}
	}
	return bsonField{}, false
}

func bsonDoc(elements ...[]byte) []byte {
	n := 5
	for _, e := range elements {
		n += len(e)
	}
	out := binary.LittleEndian.AppendUint32(make([]byte, 0, n), uint32(n))
	for _, e := range elements {
		out = append(out, e...)
	}
	return append(out, 0)
}

func bsonElement(kind byte, key string, value []byte) []byte {
	out := append([]byte{kind}, key...)
	return append(append(out, 0), value...)
}

func bsonString(key, v string) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(v)+1))
	return bsonElement(0x02, key, append(append(b, v...), 0))
}

func bsonInt32(key string, v int32) []byte {
	return bsonElement(0x10, key, binary.LittleEndian.AppendUint32(nil, uint32(v)))
}

func bsonInt64(key string, v int64) []byte {
	return bsonElement(0x12, key, binary.LittleEndian.AppendUint64(nil, uint64(v)))
}

func bsonDouble(key string, v float64) []byte {
	return bsonElement(0x01, key, binary.LittleEndian.AppendUint64(nil, math.Float64bits(v)))
}

func bsonBool(key string, v bool) []byte {
	b := byte(0)
	if v {
		b = 1
	}
	return bsonElement(0x08, key, []byte{b})
}

func bsonDate(key string, t time.Time) []byte {
	return bsonElement(0x09, key, binary.LittleEndian.AppendUint64(nil, uint64(t.UnixMilli())))
}

func bsonEmbedded(key string, doc []byte) []byte { return bsonElement(0x03, key, doc) }

func bsonArray(key string, docs ...[]byte) []byte {
	elements := make([][]byte, len(docs))
	for i, d := range docs {
		elements[i] = bsonElement(0x03, fmt.Sprint(i), d)
	}
	return bsonElement(0x04, key, bsonDoc(elements...))
}

// --- Memcached (port 11211) -------------------------------------------------------------------------------------
//
// The text protocol. Without research capture the decoy answers version and
// stats (what a scanner asks) and refuses the rest as a server with SASL
// does; with it, it stores and returns as an open cache, and records the
// commands. flush_all is the wipe.

func serveMemcached(cv *conv, h hit) *wire.Detail {
	seen := h.visitor()
	var s session
	var verbs []string
	finish := func() *wire.Detail {
		d := cv.detail(facts("commands", strings.Join(verbs, ",")), fingerprint("memcached", strings.Join(first3(verbs), ",")))
		d.Session = s.wire()
		return d
	}
	for cv.round() == nil {
		line, err := cv.line(2048)
		if err != nil {
			return finish()
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		verb := strings.ToLower(f[0])
		if len(verbs) < 16 {
			verbs = append(verbs, printable([]byte(verb), 16))
		}
		var data []byte
		if (verb == "set" || verb == "add" || verb == "replace" || verb == "append" || verb == "prepend" || verb == "cas") && len(f) >= 5 {
			var n int
			fmt.Sscanf(f[4], "%d", &n)
			if n < 0 || n > protoReadMax {
				return finish()
			}
			if data, err = cv.read(n + 2); err != nil {
				return finish()
			}
		}
		reply := "CLIENT_ERROR unauthenticated\r\n"
		switch verb {
		case "version":
			reply = "VERSION " + cv.persona().Memcached + "\r\n"
		case "stats":
			reply = memcachedStats(cv.persona())
		case "quit":
			return finish()
		}
		if cv.research && verb != "version" && verb != "stats" {
			s.loggedIn = true
			s.command(printable([]byte(line), commandMax))
			text := string(data)
			for _, u := range urlsIn(text) {
				s.url(u)
			}
			if verb == "flush_all" {
				s.exploit = "memcached-flush"
			}
			if reply = seen.memcached(verb, f, strings.TrimSuffix(text, "\r\n")); f[len(f)-1] == "noreply" {
				continue
			}
		}
		if cv.write([]byte(reply)) != nil {
			return finish()
		}
	}
	return finish()
}

// mongoWire is the newest wire version of a MongoDB release.
func mongoWire(version string) int32 {
	if strings.HasPrefix(version, "7.") {
		return 21
	}
	return 17
}

// memcachedStats is "stats" of the persona's memcached: counters that grow
// with its uptime, so no two deployments and no two asks answer alike.
func memcachedStats(p *Persona) string {
	up := int64(p.UptimeDays)*86400 + int64(p.Seed%86400) + int64(time.Since(p.LastLogin).Seconds())
	rate := int64(20 + p.Seed%300) // gets per second
	gets := up * rate
	used := p.MemLimit * int64(55+p.Seed%40) / 100 // a warm cache, never past its limit
	return fmt.Sprintf("STAT pid %d\r\nSTAT uptime %d\r\nSTAT time %d\r\nSTAT version %s\r\nSTAT libevent 2.1.12-stable\r\n"+
		"STAT pointer_size 64\r\nSTAT curr_connections %d\r\nSTAT total_connections %d\r\nSTAT cmd_get %d\r\nSTAT cmd_set %d\r\n"+
		"STAT get_hits %d\r\nSTAT bytes %d\r\nSTAT curr_items %d\r\nSTAT limit_maxbytes %d\r\nSTAT threads 4\r\nEND\r\n",
		p.PIDs[0]+300, up, time.Now().Unix(), p.Memcached, 8+p.Seed%30, up/4+int64(p.Seed%1000), gets, gets/9,
		gets*88/100, used, used/int64(300+p.Seed%1500), p.MemLimit)
}
