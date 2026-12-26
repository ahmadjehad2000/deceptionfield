package listener

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strconv"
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
	if !cv.research {
		cv.write(pgError("FATAL", "28P01", fmt.Sprintf(`password authentication failed for user "%s"`, printable([]byte(params["user"]), 63))))
		return finish()
	}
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
	statements, portals := map[string]string{}, map[string]string{}
	cv.maxRound *= 5 // A prepared statement is five messages.
	for cv.round() == nil {
		typ, payload, err := readPGMessage(cv)
		if err != nil || typ == 'X' {
			return finish()
		}
		var reply []byte
		sql, asked := "", false
		switch typ {
		case 'Q':
			sql, asked = strings.TrimRight(string(payload), "\x00"), true
		case 'P': // Parse: a name, the statement, the types of its parameters.
			if parts := strings.SplitN(string(payload), "\x00", 3); len(parts) == 3 && len(statements) < 64 {
				sql, asked = parts[1], true
				statements[parts[0]] = strings.ToLower(sql)
				reply = pgMessage('1', nil)
			}
		case 'B': // Bind: a portal, the statement's name, its values.
			if parts := strings.SplitN(string(payload), "\x00", 3); len(parts) == 3 {
				portals[clip(parts[0], 64)] = statements[parts[1]]
				reply = pgMessage('2', nil)
			}
		case 'D': // Describe: S and a statement, or P and a portal.
			if name := strings.TrimRight(string(payload), "\x00"); name != "" && name[0] == 'S' {
				reply = pgDescribed(statements[name[1:]], cv.persona())
			} else if name != "" {
				reply, _ = pgParts(portals[name[1:]], cv.persona())
			}
		case 'E': // Execute
			name, _, _ := strings.Cut(string(payload), "\x00")
			_, reply = pgParts(portals[name], cv.persona())
		case 'C':
			reply = pgMessage('3', nil)
		case 'S':
			reply = pgMessage('Z', []byte("I"))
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
			reply = pgAnswer(low, cv.persona())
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

func pgError(severity, code, message string) []byte {
	body := "S" + severity + "\x00V" + severity + "\x00C" + code + "\x00M" + message + "\x00\x00"
	return pgMessage('E', []byte(body))
}

// pgAnswer answers a simple query: one text row for version(), current_user
// and the like, a command tag otherwise.
func pgAnswer(low string, p *Persona) []byte {
	columns, rows := pgParts(low, p)
	if columns[0] == 'n' { // Only the extended protocol says so.
		columns = nil
	}
	return append(append(columns, rows...), pgMessage('Z', []byte("I"))...)
}

// pgDescribed is what a prepared statement takes and gives.
func pgDescribed(low string, p *Persona) []byte {
	n := 0
	for strings.Contains(low, "$"+strconv.Itoa(n+1)) && n < 100 {
		n++
	}
	takes := binary.BigEndian.AppendUint16(nil, uint16(n))
	for range n {
		takes = binary.BigEndian.AppendUint32(takes, 25) // text
	}
	columns, _ := pgParts(low, p)
	return append(pgMessage('t', takes), columns...)
}

// pgParts is a query's columns (or that it has none) and its rows with the
// tag that ends them.
func pgParts(low string, p *Persona) (columns, rows []byte) {
	value, column := "", "?column?"
	switch {
	case strings.Contains(low, "version()"):
		value, column = p.PostgresLong, "version"
	case strings.Contains(low, "session_user"):
		value, column = "postgres", "session_user"
	case strings.Contains(low, "current_user"):
		value, column = "postgres", "current_user"
	case strings.Contains(low, "current_database"):
		value, column = "postgres", "current_database"
	}
	tag := "SELECT 0"
	if value != "" {
		col := []byte{0, 1}
		col = append(col, column+"\x00"...)
		col = append(col, 0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0)
		columns = pgMessage('T', col)
		row := []byte{0, 1}
		row = binary.BigEndian.AppendUint32(row, uint32(len(value)))
		rows = pgMessage('D', append(row, value...))
		tag = "SELECT 1"
	} else if f := strings.Fields(low); len(f) > 0 {
		switch f[0] {
		case "create", "drop", "alter":
			if len(f) > 1 {
				tag = strings.ToUpper(f[0] + " " + f[1])
			}
		case "copy":
			tag = "COPY 0"
		case "insert":
			tag = "INSERT 0 1"
		case "update", "delete":
			tag = strings.ToUpper(f[0]) + " 0"
		case "set", "begin", "commit", "rollback":
			tag = strings.ToUpper(f[0])
		}
	}
	if columns == nil {
		columns = pgMessage('n', nil)
	}
	return columns, append(rows, pgMessage('C', []byte(tag+"\x00"))...)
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
		reply := mongoAnswer(cv, name, fields, &cred, &s, finish)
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

func mongoAnswer(cv *conv, name string, fields []bsonField, cred **wire.Credential, s *session, detail func() *wire.Detail) []byte {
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
	case "listdatabases":
		d := cv.persona().stream("mongodb")
		one, two := 4096*(200+d.n(90000)), 4096*(20+d.n(9000))
		row := func(name string, size int) []byte {
			return bsonDoc(bsonString("name", name), bsonInt64("sizeOnDisk", int64(size)), bsonBool("empty", false))
		}
		return bsonDoc(bsonArray("databases", row("admin", 40960), row("config", 4096*(12+d.n(20))), row(cv.persona().DBs[0], one),
			row("local", 4096*(20+d.n(40))), row(cv.persona().DBs[1], two)), bsonInt64("totalSize", int64(one+two+300000)), bsonDouble("ok", 1))
	case "listcollections":
		var rows [][]byte
		for _, name := range mongoCollections(cv.persona(), db) {
			rows = append(rows, bsonDoc(bsonString("name", name), bsonString("type", "collection")))
		}
		return mongoCursor(db+".$cmd.listCollections", rows...)
	case "count":
		if s.exploit == "" {
			s.exploit = "mongodb-data-dump"
		}
		return bsonDoc(bsonInt32("n", int32(900+cv.persona().stream("mongodb/"+target).n(90000))), bsonDouble("ok", 1))
	case "find", "aggregate", "getmore":
		if s.exploit == "" {
			s.exploit = "mongodb-data-dump"
		}
		var rows [][]byte
		for i := range 5 {
			first, last, mail := cv.persona().person(fmt.Sprint("mongodb/", target, i))
			id, _ := hex.DecodeString(cv.persona().stream(fmt.Sprint("mongodb-id/", target, i)).hex(12))
			binary.BigEndian.PutUint32(id, uint32(cv.persona().Pulled.Unix()-int64(i)*86400))
			rows = append(rows, bsonDoc(bsonElement(0x07, "_id", id), bsonString("name", first+" "+last), bsonString("email", mail),
				bsonDate("created", cv.persona().Pulled.AddDate(0, 0, -i))))
		}
		return mongoCursor(db+"."+target, rows...)
	case "dropdatabase", "drop", "delete":
		s.exploit = "mongodb-ransom"
		return bsonDoc(bsonInt32("n", 1), bsonDouble("ok", 1))
	case "insert", "update":
		if strings.Contains(coll, "readme") || strings.Contains(coll, "warning") || strings.Contains(coll, "recover") ||
			strings.Contains(coll, "ransom") || strings.Contains(coll, "bitcoin") {
			s.exploit = "mongodb-ransom"
		}
		return bsonDoc(bsonInt32("n", 1), bsonDouble("ok", 1))
	}
	return bsonDoc(bsonDouble("ok", 1))
}

// mongoCollections are what a database of p holds.
func mongoCollections(p *Persona, db string) []string {
	d := p.stream("mongodb/" + db)
	out := d.some(3+d.n(4), []string{"users", "customers", "invoices", "orders", "sessions", "products", "events", "logs", "payments", "tickets", "devices",
		"audit", "messages", "files", "settings", "tokens", "shipments"})
	sort.Strings(out)
	return out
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
		out = append(out, f)
		at += n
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
			switch verb {
			case "get", "gets":
				reply = ""
				for _, k := range f[1:] {
					if k == "session:admin" || k == "config" {
						reply += fmt.Sprintf("VALUE %s 0 %d\r\n%s\r\n", k, 22, "{\"role\":\"admin\",\"v\":2}")
					}
				}
				reply += "END\r\n"
			case "set", "add", "replace", "append", "prepend", "cas":
				reply = "STORED\r\n"
			case "delete":
				reply = "DELETED\r\n"
			case "flush_all":
				s.exploit = "memcached-flush"
				reply = "OK\r\n"
			case "incr", "decr":
				reply = "1\r\n"
			default:
				reply = "ERROR\r\n"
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
