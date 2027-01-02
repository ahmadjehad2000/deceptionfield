package listener

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The fingerprint suite (docs/fingerprinting.md): every protocol decoy is
// probed under several personas (TLS decoys through TLS), and the suite fails
// when an answer holds a known honeypot tell or one of our own former fixed
// values (tests/fingerprint/tells.json), when a decoy answers alike under
// every persona, or when a long token is alike under every persona while the
// rest of the answer varies, unless tells.json's constants name it as what
// every real install sends (WIRE-031).

type tell struct {
	Text            string `json:"text"`
	Source          string `json:"source"`
	CaseInsensitive bool   `json:"case_insensitive"`
}

// constantToken is a run the token check compares: 10 or more characters of
// a name, version, path or id.
var constantToken = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9._:/+=-]{9,}`)

// allowedConstants are tells.json's constants: protocol (or "http", for
// every web decoy) to the tokens every real install sends alike.
func allowedConstants(t *testing.T) map[string]map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "fingerprint", "tells.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Constants map[string]json.RawMessage
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]bool{}
	for proto, entry := range file.Constants {
		var e struct {
			Reason string
			Tokens []string
		}
		if proto == "about" {
			continue
		}
		if err := json.Unmarshal(entry, &e); err != nil || e.Reason == "" || len(e.Tokens) == 0 {
			t.Fatalf("constants.%s needs a reason and tokens", proto)
		}
		out[proto] = map[string]bool{}
		for _, tok := range e.Tokens {
			out[proto][tok] = true
		}
	}
	return out
}

// alikeTokens are the tokens found in every one of answers.
func alikeTokens(answers []string) []string {
	count := map[string]int{}
	for _, a := range answers {
		seen := map[string]bool{}
		for _, tok := range constantToken.FindAllString(a, -1) {
			if !seen[tok] {
				seen[tok] = true
				count[tok]++
			}
		}
	}
	var out []string
	for tok, n := range count {
		if n == len(answers) {
			out = append(out, tok)
		}
	}
	sort.Strings(out)
	return out
}

func loadTells(t *testing.T) []tell {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "fingerprint", "tells.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Honeypots, Former []tell }
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Honeypots) == 0 || len(file.Former) == 0 {
		t.Fatal("tells.json lists no tells")
	}
	return append(file.Honeypots, file.Former...)
}

// fingerprintProbes is what each stream decoy is asked: enough to make it say
// who it is.
func fingerprintProbes() map[string]string {
	get := func(path string) string { return httpRequest("GET", path, "", "Connection: close") }
	return map[string]string{
		"ftp": "", "telnet": "", "mysql": "",
		"hl7":           "\x0bMSH|^~\\&|SCAN|PROBE|||20260101||ADT^A01|1|P|2.5\r\x1c\r",
		"smtp":          "EHLO probe.example\r\nQUIT\r\n",
		"pop3":          "QUIT\r\n",
		"redis":         "INFO\r\nQUIT\r\n",
		"memcached":     "stats\r\nquit\r\n",
		"postgres":      string(append(pgStartup("postgres"), pgMessage('p', []byte("pw\x00"))...)),
		"mongodb":       string(mongoMsg(bsonDoc(bsonInt32("hello", 1), bsonString("$db", "admin")))),
		"elasticsearch": get("/"),
		"docker-api":    get("/info"),
		"ollama":        get("/api/tags"),
		"openai-api":    httpRequest("GET", "/v1/models", "", "Authorization: Bearer sk-probe", "Connection: close"),
		"comfyui":       get("/system_stats"),
		"ipp":           httpRequest("POST", "/ipp/print", string(ippRequest(0x000B)), "Content-Type: application/ipp", "Connection: close"),
		"adb":           string(adbPacket(adbCNXN, 0x01000000, 4096, []byte("host::\x00"))),
		"kube-api":      get("/version"),
		"ssh":           "SSH-2.0-OpenSSH_9.6\r\n",
	}
}

// overTLS are the decoys that answer only after a TLS handshake; the suite
// probes them through it, as a scanner does (WIRE-031).
var overTLS = map[string]bool{"kube-api": true}

// sameEverywhere are the decoys whose answer carries no identity of the host,
// and why; each is still checked for tells.
var sameEverywhere = map[string]string{
	"smb": "identity is in the NTLM challenge (TestNTLMClaimsThePersona)", "rdp": "the same",
	"ldap": "the same", "mssql": "the same, and its version in TestSQLServerVersionIsThePersonas",
	"git":   "a git server says nothing of itself before the client asks",
	"mqtt":  "MQTT has no server identity: every broker's CONNACK is alike",
	"dicom": "the implementation UID and name are the toolkit's own, the same on every real install",
	"tr069": "the ACS answers what the device sent",
	"snmp":  "it answers no request", "sip": "a packet decoy, in TestSIPServerIsThePersonas",
	"ftp": "vsftpd greets with its version only, as every real install of it does; the version is the persona's " +
		"distro's (3.0.5 or 3.0.3)",
	"vnc": "the RFB version line is the protocol's, the same on every server",
}

// moreProbes ask a decoy a second question, where another answer names the
// host as well: each is judged as a decoy of its own.
func moreProbes() map[string][]string {
	get := func(path string) string { return httpRequest("GET", path, "", "Connection: close") }
	return map[string][]string{
		"docker-api": {get("/version"), get("/containers/json"), get("/images/json"), httpRequest("POST", "/containers/create", `{"Image":"alpine"}`, "Connection: close")},
		"redis":      {"KEYS *\r\nQUIT\r\n", "DBSIZE\r\nCONFIG GET *\r\nKEYS *\r\nQUIT\r\n"},
		"pop3":       {"USER a\r\nPASS b\r\nSTAT\r\nUIDL\r\nRETR 1\r\nRETR 2\r\nQUIT\r\n"},
		"telnet":     {"root\r\nx\r\ncat .bash_history; cat /var/www/html/.env; ls -a /root /home/*; free; exit\r\n"},
		"mongodb": {string(mongoMsg(bsonDoc(bsonInt32("listDatabases", 1), bsonString("$db", "admin")))),
			string(mongoMsg(bsonDoc(bsonString("find", "users"), bsonString("$db", "app"))))},
		"elasticsearch": {get("/_cat/indices"), get("/customers/_search"), get("/_cluster/health")},
		"mysql":         {string(mysqlSignIn("app", "select version()")), string(mysqlSignIn("app", "show databases"))},
	}
}

// probeOnce sends input and reads until the decoy closes or is quiet, over
// TLS when secure. The first words may take seconds: some hundred probes run at
// once, on machines slower than the ones people write tests on.
func probeOnce(addr, input string, secure bool) string {
	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return ""
	}
	c := raw
	if secure {
		c = tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- probing our own decoy's self-signed certificate
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	if input != "" {
		c.Write([]byte(input))
	}
	var out bytes.Buffer
	buf := make([]byte, 4096)
	for {
		wait := 600 * time.Millisecond
		if out.Len() == 0 {
			wait = 5 * time.Second
		}
		c.SetReadDeadline(time.Now().Add(wait))
		n, err := c.Read(buf)
		out.Write(buf[:n])
		if err != nil {
			return out.String()
		}
	}
}

// withoutDate drops the Date header, which differs on every answer anyway.
func withoutDate(answer string) string {
	var keep []string
	for _, line := range strings.Split(answer, "\r\n") {
		if !strings.HasPrefix(line, "Date: ") {
			keep = append(keep, line)
		}
	}
	return strings.Join(keep, "\r\n")
}

func TestNoDecoyGivesItselfAwayUnderAnyPersona(t *testing.T) {
	tells := loadTells(t)
	allowed := allowedConstants(t)
	probes := fingerprintProbes()
	var stream []string
	for _, name := range ProtocolOrder {
		if protocols[name].stream != nil {
			stream = append(stream, name)
		}
	}
	m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{}}
	for _, name := range stream {
		m.Listeners = append(m.Listeners, wire.Listener{ID: name, Protocol: name, Port: intPtr(0)})
	}
	type question struct{ name, label, input string }
	var asked []question
	for _, name := range stream {
		asked = append(asked, question{name, name, probes[name]})
		for i, input := range moreProbes()[name] {
			asked = append(asked, question{name, name + " question " + strconv.Itoa(i+2), input})
		}
	}
	const personas = 8
	answers := map[string][]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	now := time.Now()
	for i := 0; i < personas; i++ {
		e, _ := start(t, m, 1, func(e *Engine) {
			e.SetDetail(true)
			e.SetCapture(2, "research")
			e.SetPersona(NewPersona(SeedFrom("fingerprint-"+string(rune('a'+i))), "", now))
		})
		for _, q := range asked {
			wg.Add(1)
			go func(q question, addr string) {
				defer wg.Done()
				said := probeOnce(addr, q.input, overTLS[q.name])
				if date := regexp.MustCompile(`(?i)\r\ndate: ([^\r]*)`).FindStringSubmatch(said); strings.HasPrefix(said, "HTTP/") && date != nil {
					if _, err := time.Parse(http.TimeFormat, date[1]); err != nil {
						t.Errorf("%s: the date %q is not HTTP's: one search finds it", q.label, date[1])
					}
				}
				got := withoutDate(said)
				mu.Lock()
				answers[q.label] = append(answers[q.label], got)
				mu.Unlock()
			}(q, e.addr(q.name))
		}
	}
	wg.Wait()
	for _, q := range asked {
		name, answers := q.name, answers[q.label]
		for _, answer := range answers {
			for _, tl := range tells {
				hay, needle := answer, tl.Text
				if tl.CaseInsensitive {
					hay, needle = strings.ToLower(hay), strings.ToLower(needle)
				}
				if strings.Contains(hay, needle) {
					t.Errorf("%s answers with %q: %s", name, tl.Text, tl.Source)
				}
			}
		}
		if _, ok := sameEverywhere[name]; ok {
			continue
		}
		if _, ok := probes[name]; !ok {
			t.Errorf("%s: no probe, and not listed in sameEverywhere with a reason", name)
			continue
		}
		distinct := map[string]bool{}
		for _, answer := range answers {
			distinct[answer] = true
		}
		if len(distinct) < 2 {
			t.Errorf("%s answers alike under %d personas: %q", q.label, personas, answers[0])
		}
		if answers[0] == "" {
			t.Errorf("%s said nothing to its probe", q.label)
		}
		for _, tok := range alikeTokens(answers) {
			if secs, err := strconv.ParseInt(tok, 10, 64); err == nil && secs > now.Unix()-600 && secs < now.Unix()+600 {
				continue // the clock: every server says the same time in the same second
			}
			if at, err := time.ParseInLocation("20060102150405", tok, time.Local); err == nil && at.Sub(now).Abs() < 10*time.Minute {
				continue // the same, as HL7 writes it
			}
			if !allowed[name][tok] && !(strings.HasPrefix(answers[0], "HTTP/") && allowed["http"][tok]) {
				t.Errorf("%s says %q under every persona: draw it from the persona, or list it under constants.%s "+
					"in tells.json with why every real install sends it", q.label, tok, name)
			}
		}
	}
	for name := range sameEverywhere {
		if _, ok := protocols[name]; !ok {
			t.Errorf("sameEverywhere lists %s, which is no protocol", name)
		}
	}
}

func TestPersonasAreDeterministicConsistentAndRarelyAlike(t *testing.T) {
	now := time.Now()
	a, b := NewPersona(42, "", now), NewPersona(42, "", now)
	if a.Summary()["os"] != b.Summary()["os"] || a.Host != b.Host || a.Kernel != b.Kernel || a.DockerID != b.DockerID {
		t.Fatal("one seed must draw one persona")
	}
	seen := map[string]int{}
	const draws = 1000
	for i := 0; i < draws; i++ {
		p := NewPersona(SeedFrom(string(rune(i))+"-seed"), "", now)
		var dist *distro
		for k := range distros {
			if distros[k].os == p.OS {
				dist = &distros[k]
			}
		}
		if dist == nil {
			t.Fatalf("%q is no distro of the table", p.OS)
		}
		in := func(v string, from []string) bool {
			for _, x := range from {
				if x == v {
					return true
				}
			}
			return false
		}
		if !slices.ContainsFunc(dist.kernels, func(k kernel) bool { return k.release == p.Kernel && k.build == p.KernelBuild }) || !in(p.SSH, dist.ssh) || !in(p.HTTPServer, dist.http) || !in(p.MySQL, dist.mysql) ||
			!in(p.Redis, dist.redis) || !in(p.Postgres, dist.pg) || !strings.Contains(p.PostgresLong, p.Postgres) {
			t.Fatalf("persona mixes releases: %+v", p.Summary())
		}
		if p.Domain == "" || len(p.Domain) > 15 || len(p.Host) > 15 || netbios(p.Host) != p.Host {
			t.Fatalf("names outside NetBIOS: %q %q", p.Domain, p.Host)
		}
		if _, ok := kubeBuilds[p.Kube]; !ok {
			t.Fatalf("no build for %s", p.Kube)
		}
		if _, ok := esBuilds[p.Elastic]; !ok {
			t.Fatalf("no build for %s", p.Elastic)
		}
		if p.LastLogin.After(now) || p.LoginFrom == "" || net.ParseIP(p.LoginFrom) == nil || !net.ParseIP(p.LoginFrom).IsPrivate() {
			t.Fatalf("last sign-in %v from %q", p.LastLogin, p.LoginFrom)
		}
		key := strings.Join([]string{p.OS, p.Kernel, p.SSH, p.HTTPServer, p.MySQL, p.Postgres, p.Redis, p.Host, p.Linux,
			p.Domain}, "|")
		seen[key]++
	}
	alike := 0
	for _, n := range seen {
		alike += n - 1
	}
	if alike > draws/100 {
		t.Fatalf("%d of %d personas share every name and version with another", alike, draws)
	}
	if got := NewPersona(7, "Acme Hospital", now).Domain; got != "ACMEHOSPITAL" {
		t.Fatalf("domain %q", got)
	}
	keys := []string{}
	for k := range a.Summary() {
		keys = append(keys, k)
	}
	if len(keys) != 10 {
		t.Fatalf("summary keys %v: the manager takes ten (persona.SUMMARY_KEYS)", keys)
	}
}

func TestNTLMClaimsThePersona(t *testing.T) {
	for _, seed := range []uint64{1, 2, 3, 4, 5, 6} {
		p := NewPersona(seed, "", time.Now())
		msg := newNTLM("", p).challengeMessage()
		if !bytes.Contains(msg, utf16le(p.Domain)) || !bytes.Contains(msg, utf16le(strings.ToLower(p.Host))) {
			t.Fatalf("challenge without the persona's names %q %q", p.Domain, p.Host)
		}
		if got := binary.LittleEndian.Uint16(msg[50:52]); got != p.WinBuild {
			t.Fatalf("build %d, persona %d", got, p.WinBuild)
		}
	}
	if d, h := names(`OTHER\SRV9`, NewPersona(1, "", time.Now())); d != "OTHER" || h != "SRV9" {
		t.Fatalf("a banner still names the host: %s %s", d, h)
	}
}

func TestSQLServerVersionIsThePersonas(t *testing.T) {
	p := NewPersona(9, "", time.Now())
	reply := preloginReply([]byte{0}, p)
	if !bytes.Contains(reply, []byte{byte(p.MSSQL[0]), byte(p.MSSQL[1]), byte(p.MSSQL[2] >> 8), byte(p.MSSQL[2])}) {
		t.Fatalf("prelogin %x without version %v", reply, p.MSSQL)
	}
}

func TestKubeVersionIsThePersonas(t *testing.T) {
	p := NewPersona(11, "", time.Now())
	_, body := kubeAnswer("/version", false, p, "10.1.2.3:6443")
	if !strings.Contains(body, `"gitVersion":"`+p.Kube+`"`) || !strings.Contains(body, kubeBuilds[p.Kube].golang) {
		t.Fatal(body)
	}
	if _, body := kubeAnswer("/api", false, p, "10.1.2.3:6443"); !strings.Contains(body, "10.1.2.3:6443") {
		t.Fatal(body)
	}
}

func TestSIPServerIsThePersonas(t *testing.T) {
	invite := "OPTIONS sip:100@10.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP 203.0.113.1:5060;branch=z9hG4bK1\r\n" +
		"From: <sip:probe@203.0.113.1>;tag=1\r\nTo: <sip:100@10.0.0.1>\r\nCall-ID: abc\r\nCSeq: 1 OPTIONS\r\n\r\n"
	p := NewPersona(13, "", time.Now())
	var got []byte
	serveSIP([]byte(invite), &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 5060}, func(b []byte) { got = b }, p)
	if !bytes.Contains(got, []byte("Server: Asterisk PBX "+p.Asterisk+"\r\n")) {
		t.Fatalf("%q", got)
	}
}

func TestTheFirstAnswerWaitsItsJitter(t *testing.T) {
	old := greetJitter
	t.Cleanup(func() { greetJitter = old })
	greetJitter = [2]time.Duration{20 * time.Millisecond, 25 * time.Millisecond}
	began := time.Now()
	greetWait()
	if waited := time.Since(began); waited < 20*time.Millisecond || waited > time.Second {
		t.Fatalf("waited %v", waited)
	}
	greetJitter = [2]time.Duration{}
	began = time.Now()
	greetWait()
	if time.Since(began) > 10*time.Millisecond {
		t.Fatal("no jitter must not wait")
	}
}

func TestKubeObjectUIDsComeFromThePersona(t *testing.T) {
	a := NewPersona(SeedFrom("a"), "", time.Now())
	b := NewPersona(SeedFrom("b"), "", time.Now())
	uid := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !uid.MatchString(a.objectUID("flowschema")) || a.objectUID("flowschema") != a.objectUID("flowschema") {
		t.Fatalf("not a stable UUIDv4: %s", a.objectUID("flowschema"))
	}
	if a.objectUID("flowschema") == b.objectUID("flowschema") || a.objectUID("flowschema") == a.objectUID("prioritylevel") {
		t.Fatal("two deployments, or two objects, share a uid")
	}
}

// What the decoys hold is each one's own: over many of them no answer, and no
// long part of one, may be common. The names of products and fields are.
// sqlText is all that the SQL decoys' tables hold.
func sqlText(p *Persona) (out string) {
	for _, t := range sqlTables(p) {
		out += t.name + fmt.Sprintln(t.rows)
	}
	return out
}

func TestWhatDecoysHoldIsTheirOwn(t *testing.T) {
	const hosts = 200
	for name, of := range map[string]func(*Persona) string{
		"docker containers": func(p *Persona) string {
			var out string
			for _, c := range dockerContainers(p) {
				out += c.id + " " + c.imageID + " " + strconv.FormatInt(c.size, 10) + " " + c.created.String() + "\n"
			}
			return out
		},
		"redis keys": func(p *Persona) string { return strings.Join(newRedisStore(p).list("*"), " ") },
		"mail":       func(p *Persona) string { return strings.Join(popMessages(p), "") },
		"mongodb": func(p *Persona) string {
			var s session
			cv := &conv{p: p, research: true}
			var c *wire.Credential
			find := bsonFields(bsonDoc(bsonString("find", mongoCollections(p, p.DBs[0])[0]), bsonString("$db", p.DBs[0])))
			return string(mongoAnswer(cv, "find", find, &c, &s, nil, &visitor{}))
		},
		"search": func(p *Persona) string { return esSearch("/_search", p, esIndices(p)) + esCat(esIndices(p), "") },
		"tables": func(p *Persona) string { return fmt.Sprint(sqlText(p)) },
	} {
		whole, tokens := map[string]int{}, map[string]int{}
		for i := range hosts {
			text := of(NewPersona(SeedFrom("own-"+strconv.Itoa(i)), "", time.Unix(1790000000, 0)))
			whole[text]++
			mine := map[string]bool{}
			for _, tok := range regexp.MustCompile(`[A-Za-z0-9]{14,}`).FindAllString(text, -1) {
				mine[tok] = true
			}
			for tok := range mine {
				tokens[tok]++
			}
		}
		if len(whole) != hosts {
			t.Errorf("%s: %d different of %d", name, len(whole), hosts)
		}
		for tok, n := range tokens {
			if n > hosts/20 {
				t.Errorf("%s: %d of %d hold %q", name, n, hosts, tok)
			}
		}
	}
}

// Build numbers are the makers', never invented: whoever looks one up finds
// the release a decoy claims.
func TestEveryReleaseHasItsRealBuild(t *testing.T) {
	commit := regexp.MustCompile(`^[0-9a-f]{40}$`)
	for _, v := range mongoVersions {
		if !commit.MatchString(mongoBuilds[v]) {
			t.Errorf("MongoDB %s has no commit", v)
		}
	}
	for _, v := range elasticVersions {
		if b := esBuilds[v]; !commit.MatchString(b[3]) || len(b[4]) != 30 {
			t.Errorf("Elasticsearch %s: %v", v, b)
		}
	}
	for _, v := range kubeVersions {
		if b := kubeBuilds[v]; !commit.MatchString(b.commit) || b.date == "" {
			t.Errorf("Kubernetes %s: %v", v, b)
		}
	}
	for _, v := range dockerVersions {
		if dockerReleases[v].commit == "" {
			t.Errorf("Docker %s has no commit", v)
		}
	}
	for _, name := range []string{"persona.go", "webdecoys.go", "kubeapi.go"} {
		if src, _ := os.ReadFile(name); strings.Contains(string(src), "versionHash") {
			t.Errorf("%s makes a commit up", name)
		}
	}
}

func TestEachPostgresConnectionIsAProcessOfItsOwn(t *testing.T) {
	addr, _ := protoEngine(t, "postgres", "research")
	key := func() string {
		said := probeOnce(addr, string(append(pgStartup("app"), pgMessage('p', []byte("pw\x00"))...)), false)
		i := strings.Index(said, "K\x00\x00\x00\x0c")
		if i < 0 || len(said) < i+13 {
			t.Fatalf("no key data: %q", said)
		}
		return said[i+5 : i+13]
	}
	if a, b := key(), key(); a == b || strings.HasPrefix(a, "\x00\x0009") {
		t.Fatalf("%x and %x", a, b)
	}
}

func TestLDAPSpeaksForItsOwnWindows(t *testing.T) {
	for build, want := range map[uint16]string{14393: ", v3839", 17763: ", v4563", 20348: ", v4f7c"} {
		if got := ldapSays(ldapNeedsBind, &Persona{WinBuild: build}); !strings.HasSuffix(got, want) {
			t.Errorf("build %d: %q", build, got)
		}
	}
}

// What nmap -sV asks first, and what it knows each server by.
func TestAnHTTP10RequestIsAnsweredAsTheServerDoes(t *testing.T) {
	for protocol, want := range map[string]string{
		"elasticsearch": `(?s)^HTTP/1\.0 200 OK\r\n.*[Cc]ontent-[Tt]ype: application/json; charset=UTF-8\r\n[Cc]ontent-[Ll]ength: \d+\r\n\r\n\{.*"name" : "[^"]+",\n  "cluster_name" : "[^"]+",` +
			`\n  "cluster_uuid" : "[^"]*",\n  "version" : \{\n    "number" : "[\w._-]+",.*"lucene_version" : "[^"]+".*"tagline" : "You Know, for Search"\n\}\n$`,
		"docker-api": `^HTTP/1\.0 \d{3} `, "ollama": `^HTTP/1\.0 200 OK`, "comfyui": `^HTTP/1\.1 `,
	} {
		addr, _ := protoEngine(t, protocol, "research")
		began := time.Now()
		if got := exchange(t, addr, "GET / HTTP/1.0\r\n\r\n"); !regexp.MustCompile(want).MatchString(got) {
			t.Errorf("%s: %q", protocol, got)
		}
		if time.Since(began) > 2*time.Second {
			t.Errorf("%s keeps an HTTP/1.0 connection open", protocol)
		}
	}
}
