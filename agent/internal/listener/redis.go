package listener

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The Redis decoy (port 6379): every command but AUTH and HELLO is refused
// with NOAUTH, and AUTH fails. With research capture it answers as an open
// server would and records the commands, so the classic attacks show:
// CONFIG SET dir/dbfilename to write a file, SLAVEOF/REPLICAOF to a rogue
// master, MODULE LOAD.

// readRESP reads one command: an array of bulk strings, or an inline line.
func readRESP(cv *conv) ([]string, error) {
	if err := cv.round(); err != nil {
		return nil, err
	}
	line, err := cv.line(4096)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(line, "*") {
		return strings.Fields(line), nil
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil || n < 0 || n > 64 {
		return nil, errLimit
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		head, err := cv.line(32)
		if err != nil || !strings.HasPrefix(head, "$") {
			return nil, errLimit
		}
		k, err := strconv.Atoi(head[1:])
		if err != nil || k < 0 || k > 8192 {
			return nil, errLimit
		}
		b, err := cv.read(k + 2)
		if err != nil {
			return nil, err
		}
		out = append(out, string(b[:k]))
	}
	return out, nil
}

func bulk(values ...string) string {
	if len(values) == 1 {
		return fmt.Sprintf("$%d\r\n%s\r\n", len(values[0]), values[0])
	}
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(values))
	for _, v := range values {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(v), v)
	}
	return b.String()
}

// redisInfo is INFO of the persona's server.
func redisInfo(p *Persona) string {
	return fmt.Sprintf("# Server\r\nredis_version:%s\r\nredis_mode:standalone\r\nos:Linux %s x86_64\r\narch_bits:64\r\n"+
		"process_id:%d\r\ntcp_port:6379\r\nuptime_in_seconds:%d\r\nuptime_in_days:%d\r\n# Clients\r\nconnected_clients:%d\r\n"+
		"# Memory\r\nused_memory_human:%d.%02dM\r\n# Persistence\r\nrdb_last_save_time:%d\r\n# Replication\r\nrole:master\r\n"+
		"connected_slaves:0\r\n# Keyspace\r\ndb0:keys=%d,expires=%d,avg_ttl=0\r\n", p.Redis, p.Kernel, p.PIDs[1]-120,
		p.UptimeDays*86400+int(p.Seed%86400), p.UptimeDays, 2+int(p.Seed%5), 1+int(p.Seed%7), int(p.Seed>>16%100),
		time.Now().Add(-time.Duration(p.Seed%3600)*time.Second).Unix(), p.RedisKeys, p.RedisKeys/7)
}

// redisStore is what one connection sees: the persona's keys, and what the
// client changed. It ends with the connection.
type redisStore struct {
	keys   map[string]string
	config map[string]string
	size   int
}

const redisStoreMax = 64 << 10 // characters a client may store

func newRedisStore(p *Persona) *redisStore {
	d := p.stream("redis")
	r := &redisStore{keys: map[string]string{}, config: map[string]string{"dir": "/var/lib/redis", "dbfilename": "dump.rdb", "requirepass": "",
		"port": "6379", "maxmemory": "0", "appendonly": "no", "save": "3600 1 300 100 60 10000", "protected-mode": "no", "databases": "16"}}
	db := p.DBs[0]
	before := d.some(2+d.n(3), []string{"session:", "sess:", "cache:" + db + ":", db + ":user:", "queue:" + db + ":", "rate:", "lock:", "token:", "cart:", "views:", "job:", "celery-task-meta-"})
	for len(r.keys) < p.RedisKeys {
		kind := d.pick(before)
		name := kind + strconv.Itoa(1000+d.n(90000))
		if kind == "session:" || kind == "sess:" || kind == "token:" || kind == "celery-task-meta-" {
			name = kind + d.hex(8)
		}
		r.keys[name] = d.pick([]string{strconv.Itoa(d.n(5000)), d.hex(16), fmt.Sprintf(`{"id":%d,"ok":true}`, d.n(90000)), "1", d.id(24)})
	}
	return r
}

func (r *redisStore) list(pattern string) []string {
	var out []string
	for k := range r.keys {
		if ok, _ := path.Match(pattern, k); ok || pattern == "*" || pattern == "" {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func (r *redisStore) set(name, value string) {
	if r.size += len(name) + len(value); r.size <= redisStoreMax {
		r.keys[name] = value
	}
}

// redisArray is a reply of several values, however few.
func redisArray(values []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(values))
	for _, v := range values {
		b.WriteString(bulk(v))
	}
	return b.String()
}

func serveRedis(cv *conv, h hit) *wire.Detail {
	var cred *wire.Credential
	var s session
	var verbs []string
	finish := func() *wire.Detail {
		d := cv.detail(facts("commands", strings.Join(verbs, ",")), fingerprint("redis", strings.Join(first3(verbs), ",")))
		d.Credential, d.Session = cred, s.wire()
		return d
	}
	seen := h.visitor()
	for {
		args, err := readRESP(cv)
		if err != nil {
			return finish()
		}
		if len(args) == 0 {
			continue
		}
		verb := strings.ToUpper(args[0])
		if len(verbs) < 16 {
			verbs = append(verbs, printable([]byte(verb), 16))
		}
		reply := "-NOAUTH Authentication required.\r\n"
		switch verb {
		case "AUTH":
			user, pass := "default", ""
			if len(args) == 2 {
				pass = args[1]
			} else if len(args) >= 3 {
				user, pass = args[1], args[2]
			}
			cv.signIn(&cred, protoCredential("redis", user, []byte(pass)), finish)
			reply = "-WRONGPASS invalid username-password pair or user is disabled.\r\n"
		case "HELLO":
			for i := 1; i+2 < len(args); i++ {
				if strings.EqualFold(args[i], "AUTH") {
					cv.signIn(&cred, protoCredential("redis", args[i+1], []byte(args[i+2])), finish)
					reply = "-WRONGPASS invalid username-password pair or user is disabled.\r\n"
				}
			}
		case "QUIT":
			cv.write([]byte("+OK\r\n"))
			return finish()
		}
		if cv.research {
			line := strings.Join(args, " ")
			s.command(line)
			for _, u := range urlsIn(line) { // A cron line or a key's value names what it would fetch.
				s.url(u)
			}
			seen.mu.Lock()
			if seen.redis == nil {
				seen.redis = newRedisStore(cv.persona())
				for _, l := range seen.leads {
					rows := leadRows(l, "127.0.0.1")
					seen.redis.keys["config:"+strings.TrimSuffix(rows[0][0], "_host")] = fmt.Sprintf(`{"host":"%s","port":%s,"user":"%s","password":"%s"}`, rows[0][1], rows[1][1], rows[2][1], rows[3][1])
				}
			}
			reply = redisResearch(verb, args, &s, cv.persona(), seen.redis)
			seen.mu.Unlock()
		}
		if cv.write([]byte(reply)) != nil {
			return finish()
		}
	}
}

func first3(v []string) []string {
	if len(v) > 3 {
		return v[:3]
	}
	return v
}

// redisResearch answers as an unprotected server would, and records what the
// classic attacks give away. Nothing is ever written or fetched.
func redisResearch(verb string, args []string, s *session, p *Persona, store *redisStore) string {
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	switch verb {
	case "SET":
		store.set(arg(1), arg(2))
		s.loggedIn = true
		return "+OK\r\n"
	case "FLUSHALL", "FLUSHDB":
		clear(store.keys)
		s.loggedIn = true
		return "+OK\r\n"
	case "DEL", "UNLINK", "EXISTS", "EXPIRE":
		n := 0
		for i, k := range args[1:] {
			if _, ok := store.keys[k]; ok && (verb != "EXPIRE" || i == 0) {
				if n++; verb == "DEL" || verb == "UNLINK" {
					delete(store.keys, k)
				}
			}
		}
		s.loggedIn = true
		return ":" + strconv.Itoa(n) + "\r\n"
	case "BGSAVE":
		s.loggedIn = true
		return "+Background saving started\r\n"
	case "AUTH", "HELLO", "SELECT", "SAVE", "CLIENT":
		s.loggedIn = true
		return "+OK\r\n"
	case "PING":
		return "+PONG\r\n"
	case "INFO":
		return bulk(redisInfo(p))
	case "DBSIZE":
		return ":" + strconv.Itoa(len(store.keys)) + "\r\n"
	case "KEYS":
		return redisArray(store.list(arg(1)))
	case "SCAN":
		pattern := "*"
		for i := 2; i+1 < len(args); i++ {
			if strings.EqualFold(args[i], "MATCH") {
				pattern = args[i+1]
			}
		}
		return "*2\r\n$1\r\n0\r\n" + redisArray(store.list(pattern))
	case "TYPE":
		if _, ok := store.keys[arg(1)]; ok {
			return "+string\r\n"
		}
		return "+none\r\n"
	case "TTL":
		if _, ok := store.keys[arg(1)]; ok {
			return ":-1\r\n"
		}
		return ":-2\r\n"
	case "GET":
		if v, ok := store.keys[arg(1)]; ok {
			return bulk(v)
		}
		return "$-1\r\n"
	case "CONFIG":
		if strings.EqualFold(arg(1), "SET") {
			switch strings.ToLower(arg(2)) {
			case "dir", "dbfilename":
				s.exploit = "redis-file-write"
			}
			if name := strings.ToLower(arg(2)); store.size < redisStoreMax && len(store.config) < 64 {
				store.config[name] = arg(3)
				store.size += len(arg(3))
			}
			return "+OK\r\n"
		}
		var found []string
		for name := range store.config {
			if ok, _ := path.Match(strings.ToLower(arg(2)), name); ok {
				found = append(found, name)
			}
		}
		slices.Sort(found)
		var pairs []string
		for _, name := range found {
			pairs = append(pairs, name, store.config[name])
		}
		return redisArray(pairs)
	case "SLAVEOF", "REPLICAOF":
		if !strings.EqualFold(arg(1), "NO") {
			s.exploit = "redis-rogue-master"
			s.url("redis://" + arg(1) + ":" + arg(2))
		}
		return "+OK\r\n"
	case "MODULE":
		if strings.EqualFold(arg(1), "LOAD") {
			s.exploit = "redis-module-load"
			s.file(arg(2))
		}
		return "-ERR Error loading the extension. Please check the server logs.\r\n"
	case "EVAL", "EVALSHA":
		s.exploit = "redis-lua"
		return "-ERR user_script:1: Script attempted to access nonexistent global variable\r\n"
	}
	return fmt.Sprintf("-ERR unknown command '%s', with args beginning with: \r\n", printable([]byte(verb), 32))
}
