package listener

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What memcached, MongoDB, the MQTT broker, the mailbox and the Android box
// remember of one visitor, or answer where they used to say nothing.

// --- Memcached ----------------------------------------------------------------------------------------------------

type cached struct {
	flags, value string
	until        time.Time // zero for ever
	cas          int
}

// memcached answers one command of an open cache; f is its line's words, data
// what a storing command brought.
func (v *visitor) memcached(verb string, f []string, data string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.cache == nil {
		role := `{"role":"admin","v":2}`
		v.cache = map[string]cached{"session:admin": {flags: "0", value: role, cas: 1}, "config": {flags: "0", value: role, cas: 2}}
		v.cacheN = 2
	}
	now := time.Now()
	get := func(k string) (cached, bool) {
		c, ok := v.cache[k]
		if ok && !c.until.IsZero() && now.After(c.until) {
			delete(v.cache, k)
			ok = false
		}
		return c, ok
	}
	key := ""
	if len(f) > 1 {
		key = f[1]
	}
	have, there := get(key)
	switch verb {
	case "get", "gets":
		out := ""
		for _, k := range f[1:] {
			if c, ok := get(k); ok {
				more := ""
				if verb == "gets" {
					more = " " + strconv.Itoa(c.cas)
				}
				out += fmt.Sprintf("VALUE %s %s %d%s\r\n%s\r\n", k, c.flags, len(c.value), more, c.value)
			}
		}
		return out + "END\r\n"
	case "set", "add", "replace", "append", "prepend", "cas":
		if len(f) < 5 || len(key) > 250 {
			return "ERROR\r\n"
		}
		switch {
		case verb == "add" && there, (verb == "replace" || verb == "append" || verb == "prepend") && !there:
			return "NOT_STORED\r\n"
		case verb == "cas" && !there:
			return "NOT_FOUND\r\n"
		case verb == "cas" && len(f) > 5 && f[5] != strconv.Itoa(have.cas):
			return "EXISTS\r\n"
		case verb == "append":
			data = have.value + data
		case verb == "prepend":
			data += have.value
		}
		size := len(data)
		for k, c := range v.cache {
			if k != key {
				size += len(c.value)
			}
		}
		if size > visitorText || !there && len(v.cache) >= 256 {
			return "SERVER_ERROR out of memory storing object\r\n"
		}
		v.cacheN++
		c := cached{flags: f[2], value: data, cas: v.cacheN}
		if secs, _ := strconv.Atoi(f[3]); secs > 30*86400 {
			c.until = time.Unix(int64(secs), 0)
		} else if secs > 0 {
			c.until = now.Add(time.Duration(secs) * time.Second)
		}
		v.cache[key] = c
		return "STORED\r\n"
	case "delete":
		if !there {
			return "NOT_FOUND\r\n"
		}
		delete(v.cache, key)
		return "DELETED\r\n"
	case "touch":
		if !there {
			return "NOT_FOUND\r\n"
		}
		return "TOUCHED\r\n"
	case "flush_all":
		clear(v.cache)
		return "OK\r\n"
	case "incr", "decr":
		if !there {
			return "NOT_FOUND\r\n"
		}
		n, err := strconv.ParseUint(have.value, 10, 64)
		by := uint64(0)
		if len(f) > 2 {
			by, _ = strconv.ParseUint(f[2], 10, 64)
		}
		if err != nil {
			return "CLIENT_ERROR cannot increment or decrement non-numeric value\r\n"
		}
		if verb == "incr" {
			n += by
		} else {
			n -= min(by, n)
		}
		v.cacheN++
		have.value, have.cas = strconv.FormatUint(n, 10), v.cacheN
		v.cache[key] = have
		return have.value + "\r\n"
	case "verbosity":
		return "OK\r\n"
	}
	return "ERROR\r\n"
}

// --- MongoDB ------------------------------------------------------------------------------------------------------

type mongoHeld struct {
	gone map[string]bool     // databases, and collections as database.collection
	made map[string][][]byte // what was put in a collection, by database.collection
	size int
	open map[int64]mongoRead
}

// mongoRead is a find that has more to give.
type mongoRead struct {
	ns   string
	next int
}

// mongoBatch is how many documents one answer holds.
const mongoBatch = 101

// mongoCount is how many documents a collection of the persona's has.
func mongoCount(p *Persona, db, coll string) int {
	return 900 + p.stream("mongodb/"+db+"."+coll).n(90000)
}

func mongoRow(p *Persona, coll string, i int) []byte {
	first, last, mail := p.person(fmt.Sprint("mongodb/", coll, i))
	id, _ := hex.DecodeString(p.stream(fmt.Sprint("mongodb-id/", coll, i)).hex(12))
	at := p.Pulled.Add(-time.Duration(i) * 37 * time.Minute)
	binary.BigEndian.PutUint32(id, uint32(at.Unix()))
	return bsonDoc(bsonElement(0x07, "_id", id), bsonString("name", first+" "+last), bsonString("email", mail), bsonDate("created", at))
}

// number reads a BSON number.
func (f bsonField) number() int {
	switch {
	case f.kind == 0x10 && len(f.raw) >= 4:
		return int(int32(binary.LittleEndian.Uint32(f.raw)))
	case f.kind == 0x12 && len(f.raw) >= 8:
		return int(binary.LittleEndian.Uint64(f.raw))
	case f.kind == 0x01 && len(f.raw) >= 8:
		return int(math.Float64frombits(binary.LittleEndian.Uint64(f.raw)))
	}
	return 0
}

func (v *visitor) mongoCollections(p *Persona, db string) []string {
	var out []string
	if !v.mongo.gone[db] && (db == p.DBs[0] || db == p.DBs[1]) {
		for _, c := range mongoCollections(p, db) {
			if !v.mongo.gone[db+"."+c] {
				out = append(out, c)
			}
		}
	}
	for ns := range v.mongo.made {
		if c, ok := strings.CutPrefix(ns, db+"."); ok {
			out = append(out, c)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// mongoDoes answers a command on an open server.
func (v *visitor) mongoDoes(p *Persona, command, db, coll string, fields []bsonField) []byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.mongo == nil {
		v.mongo = &mongoHeld{gone: map[string]bool{}, made: map[string][][]byte{}, open: map[int64]mongoRead{}}
		for _, l := range v.leads {
			ns, doc := p.DBs[0]+".connections", [][]byte{}
			for _, row := range leadRows(l, "127.0.0.1") {
				doc = append(doc, bsonString(row[0][strings.LastIndex(row[0], "_")+1:], row[1]))
			}
			v.mongo.made[ns] = append(v.mongo.made[ns], bsonDoc(doc...))
		}
	}
	db, coll = printable([]byte(db), 64), printable([]byte(coll), 120)
	ns := db + "." + coll
	ok := bsonDouble("ok", 1)
	made, mine := v.mongo.made[ns]
	theirs := !mine && slices.Contains(v.mongoCollections(p, db), coll)
	has := len(made)
	if theirs {
		has = mongoCount(p, db, coll)
	}
	row := func(i int) []byte {
		if mine {
			return made[i]
		}
		return mongoRow(p, coll, i)
	}
	switch command {
	case "listdatabases":
		d := p.stream("mongodb")
		one, two := 4096*(200+d.n(90000)), 4096*(20+d.n(9000))
		sizes := map[string]int{"admin": 40960, "config": 4096 * (12 + d.n(20)), "local": 4096 * (20 + d.n(40)), p.DBs[0]: one, p.DBs[1]: two}
		for name := range sizes {
			if v.mongo.gone[name] {
				delete(sizes, name)
			}
		}
		for ns := range v.mongo.made {
			name, _, _ := strings.Cut(ns, ".")
			if sizes[name] == 0 {
				sizes[name] = 40960
			}
		}
		var rows [][]byte
		total := 0
		for _, name := range slices.Sorted(maps.Keys(sizes)) {
			rows = append(rows, bsonDoc(bsonString("name", name), bsonInt64("sizeOnDisk", int64(sizes[name])), bsonBool("empty", false)))
			total += sizes[name]
		}
		return bsonDoc(bsonArray("databases", rows...), bsonInt64("totalSize", int64(total)), ok)
	case "listcollections":
		var rows [][]byte
		for _, name := range v.mongoCollections(p, db) {
			rows = append(rows, bsonDoc(bsonString("name", name), bsonString("type", "collection")))
		}
		return mongoCursor(db+".$cmd.listCollections", rows...)
	case "count":
		return bsonDoc(bsonInt32("n", int32(has)), ok)
	case "aggregate":
		if text := string(rawOf(fields, "pipeline")); strings.Contains(text, "$group") || strings.Contains(text, "$count") { // countDocuments
			if has == 0 {
				return mongoCursor(ns)
			}
			return mongoCursor(ns, bsonDoc(bsonInt32("_id", 1), bsonInt32("n", int32(has))))
		}
		fallthrough
	case "find":
		most, batch := has, mongoBatch
		if f, ok := bsonGet(fields, "limit"); ok && f.number() > 0 {
			most = min(most, f.number())
		}
		if f, ok := bsonGet(fields, "batchSize"); ok && f.number() > 0 {
			batch = min(batch, f.number())
		}
		return v.mongoPage(ns, 0, most, min(batch, most), row, "firstBatch")
	case "getmore":
		f, _ := bsonGet(fields, "getMore")
		id := int64(f.number())
		read, there := v.mongo.open[id]
		if !there {
			return mongoError(43, "CursorNotFound", "cursor id "+strconv.FormatInt(id, 10)+" not found")
		}
		delete(v.mongo.open, id)
		db, coll, _ = strings.Cut(read.ns, ".")
		made, mine = v.mongo.made[read.ns]
		has = len(made)
		if !mine {
			has = mongoCount(p, db, coll)
		}
		return v.mongoPage(read.ns, read.next, has, mongoBatch, row, "nextBatch")
	case "killcursors":
		clear(v.mongo.open)
		return bsonDoc(ok)
	case "dropdatabase":
		v.mongo.gone[db] = len(v.mongo.gone) < 256
		for ns := range v.mongo.made {
			if strings.HasPrefix(ns, db+".") {
				delete(v.mongo.made, ns)
			}
		}
		return bsonDoc(bsonString("dropped", db), ok)
	case "drop":
		if !mine && !theirs {
			return mongoError(26, "NamespaceNotFound", "ns not found")
		}
		delete(v.mongo.made, ns)
		v.mongo.gone[ns] = len(v.mongo.gone) < 256
		return bsonDoc(bsonInt32("nIndexesWas", 1), bsonString("ns", ns), ok)
	case "delete": // Of a filter it takes no notice: who wipes, wipes all.
		if mine {
			v.mongo.made[ns] = nil
		} else if theirs && len(v.mongo.made) < visitorRows {
			v.mongo.made[ns] = nil
		}
		return bsonDoc(bsonInt32("n", int32(has)), ok)
	case "insert":
		n := 0
		for _, doc := range bsonFields(rawOf(fields, "documents")) {
			if doc.kind != 0x03 {
				continue
			}
			n++
			if v.mongo.size+len(doc.raw) <= visitorText && (mine || len(v.mongo.made) < visitorRows) {
				if theirs && !mine { // The persona's own stay in front.
					for i := range min(has, 5) {
						made = append(made, mongoRow(p, coll, i))
					}
				}
				mine = true
				v.mongo.size += len(doc.raw)
				made = append(made, slices.Clone(doc.raw))
				v.mongo.made[ns] = made
			}
		}
		return bsonDoc(bsonInt32("n", int32(n)), ok)
	case "update":
		return bsonDoc(bsonInt32("n", int32(min(has, 1))), bsonInt32("nModified", int32(min(has, 1))), ok)
	}
	return bsonDoc(ok)
}

// mongoPage is a batch of a read, with a cursor when there is more.
func (v *visitor) mongoPage(ns string, from, most, batch int, row func(int) []byte, name string) []byte {
	var rows [][]byte
	for i := from; i < most && len(rows) < batch; i++ {
		rows = append(rows, row(i))
	}
	id := int64(0)
	if from+len(rows) < most && len(v.mongo.open) < visitorRows {
		id = time.Now().UnixNano() & (1<<52 - 1)
		v.mongo.open[id] = mongoRead{ns, from + len(rows)}
	}
	return bsonDoc(bsonEmbedded("cursor", bsonDoc(bsonArray(name, rows...), bsonInt64("id", id), bsonString("ns", ns))), bsonDouble("ok", 1))
}

func rawOf(fields []bsonField, key string) []byte {
	f, _ := bsonGet(fields, key)
	return f.raw
}

// --- MQTT ---------------------------------------------------------------------------------------------------------

// mqttKeep keeps a retained message; an empty one takes the topic's away.
func (v *visitor) mqttKeep(topic, text string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.kept == nil {
		v.kept = map[string]string{}
	}
	if text == "" {
		delete(v.kept, topic)
	} else if _, have := v.kept[topic]; (have || len(v.kept) < visitorRows) && len(text) <= visitorText/visitorRows && len(topic) < 200 {
		v.kept[topic] = text
	}
}

// mqttKept are the retained messages a subscription gets at once.
func (v *visitor) mqttKept(filter string, level byte) []byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []byte
	for _, topic := range slices.Sorted(maps.Keys(v.kept)) {
		if !mqttFits(filter, topic) {
			continue
		}
		body := append(binary.BigEndian.AppendUint16(nil, uint16(len(topic))), topic...)
		if level == 5 {
			body = append(body, 0)
		}
		body = append(body, v.kept[topic]...)
		out = append(out, 0x31)
		for n := len(body); ; {
			b := byte(n % 128)
			if n /= 128; n > 0 {
				out = append(out, b|0x80)
				continue
			}
			out = append(out, b)
			break
		}
		out = append(out, body...)
	}
	return out
}

func mqttFits(filter, topic string) bool {
	f, t := strings.Split(filter, "/"), strings.Split(topic, "/")
	for i, one := range f {
		if one == "#" {
			return true
		}
		if i >= len(t) || one != "+" && one != t[i] {
			return false
		}
	}
	return len(f) == len(t)
}

// --- POP3 ---------------------------------------------------------------------------------------------------------

// mailGone are the messages this visitor deleted in an earlier connection.
func (v *visitor) mailGone() map[int]bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return maps.Clone(v.mail)
}

func (v *visitor) mailDrop(marked map[int]bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.mail == nil {
		v.mail = map[int]bool{}
	}
	maps.Copy(v.mail, marked)
}

// mailNumber is the number the mailbox gives message i: those that are gone are
// not counted.
func mailNumber(i int, gone map[int]bool) int {
	n := 1
	for k := range i {
		if !gone[k] {
			n++
		}
	}
	return n
}

// mailIndex is which of all messages (from 1) has that number; 0 for none.
func mailIndex(n, all int, gone map[int]bool) int {
	for i := range all {
		if !gone[i] && mailNumber(i, gone) == n {
			return i + 1
		}
	}
	return 0
}

// --- Android ------------------------------------------------------------------------------------------------------

// adbSays is what an Android box prints for the commands a visitor starts
// with. It runs nothing: for anything else it has no such program.
func adbSays(line string, p *Persona) string {
	prop := func(name string) string {
		for _, part := range strings.Split(p.ADB, ";") {
			if k, v, ok := strings.Cut(part, "="); ok && k == name {
				return v
			}
		}
		return ""
	}
	var out strings.Builder
	for _, one := range strings.FieldsFunc(line, func(r rune) bool { return r == ';' || r == '&' || r == '|' || r == '\n' }) {
		f := strings.Fields(one)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "id":
			out.WriteString("uid=2000(shell) gid=2000(shell) groups=2000(shell),1004(input),1007(log),1011(adb),1015(sdcard_rw),3003(inet) context=u:r:shell:s0\n")
		case "whoami":
			out.WriteString("shell\n")
		case "pwd":
			out.WriteString("/\n")
		case "echo":
			out.WriteString(strings.Trim(strings.Join(f[1:], " "), `"'`) + "\n")
		case "uname":
			if len(f) > 1 {
				out.WriteString("Linux localhost 4.9.113 #1 SMP PREEMPT armv8l\n")
			} else {
				out.WriteString("Linux\n")
			}
		case "getprop":
			name := strings.Join(f[1:], "")
			if name == "ro.product.cpu.abi" {
				out.WriteString("arm64-v8a\n")
			} else {
				out.WriteString(prop(name) + "\n")
			}
		case "ls":
			out.WriteString("acct\nbin\ncache\nconfig\ndata\ndev\netc\nmnt\nodm\noem\nproc\nproduct\nsbin\nsdcard\nstorage\nsys\nsystem\nvendor\n")
		case "cd", "rm", "chmod", "mkdir", "sleep", "kill", "exit", "setprop", "input", "am":
		case "su":
			out.WriteString("/system/bin/sh: su: not found\n")
		case "pm":
			if len(f) > 1 && f[1] == "install" {
				out.WriteString("avc:  denied  { read } for  scontext=u:r:system_server:s0\nError: Unable to open file: " + clip(f[len(f)-1], 120) + "\n")
			} else {
				out.WriteString("package:com.android.settings\npackage:com.android.providers.media\npackage:com.android.shell\npackage:com.google.android.gms\n")
			}
		case "wget", "curl", "busybox", "nc", "toybox":
			out.WriteString("/system/bin/sh: " + f[0] + ": not found\n")
		default:
			out.WriteString("/system/bin/sh: " + printable([]byte(f[0]), 60) + ": not found\n")
		}
	}
	return out.String()
}
