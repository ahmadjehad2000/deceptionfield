package listener

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The fingerprint suite (docs/fingerprinting.md): every protocol decoy is
// probed under several personas, and the suite fails when an answer holds a
// known honeypot tell or one of our own former fixed values
// (tests/fingerprint/tells.json), or when a decoy answers alike under every
// persona, which would mark every deployment the same way.

type tell struct {
	Text            string `json:"text"`
	Source          string `json:"source"`
	CaseInsensitive bool   `json:"case_insensitive"`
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
	}
}

// sameEverywhere are the decoys whose answer carries no identity of the host,
// and why; each is still checked for tells.
var sameEverywhere = map[string]string{
	"smb": "identity is in the NTLM challenge (TestNTLMClaimsThePersona)", "rdp": "the same",
	"ldap": "the same", "mssql": "the same, and its version in TestSQLServerVersionIsThePersonas",
	"kube-api": "behind TLS; its version in TestKubeVersionIsThePersonas",
	"git":      "a git server says nothing of itself before the client asks",
	"mqtt":     "MQTT has no server identity: every broker's CONNACK is alike",
	"dicom":    "the implementation UID and name are the toolkit's own, the same on every real install",
	"hl7":      "an MLLP acknowledgement echoes the sender and carries no server identity",
	"tr069":    "the ACS answers what the device sent",
	"snmp":     "it answers no request", "sip": "a packet decoy, in TestSIPServerIsThePersonas",
	"ftp": "vsftpd greets with its version only, as every real install of it does; the version is the persona's " +
		"distro's (3.0.5 or 3.0.3)",
	"vnc": "the RFB version line is the protocol's, the same on every server",
}

// probeOnce sends input and reads until the decoy closes or is quiet.
func probeOnce(addr, input string) string {
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return ""
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	if input != "" {
		c.Write([]byte(input))
	}
	var out bytes.Buffer
	buf := make([]byte, 4096)
	for {
		c.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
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
	const personas = 5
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
		for _, name := range stream {
			wg.Add(1)
			go func(name, addr string) {
				defer wg.Done()
				got := withoutDate(probeOnce(addr, probes[name]))
				mu.Lock()
				answers[name] = append(answers[name], got)
				mu.Unlock()
			}(name, e.addr(name))
		}
	}
	wg.Wait()
	for _, name := range stream {
		for _, answer := range answers[name] {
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
		for _, answer := range answers[name] {
			distinct[answer] = true
		}
		if len(distinct) < 2 {
			t.Errorf("%s answers alike under %d personas: %q", name, personas, answers[name][0])
		}
		if answers[name][0] == "" {
			t.Errorf("%s said nothing to its probe", name)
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
		if !in(p.Kernel, dist.kernels) || !in(p.SSH, dist.ssh) || !in(p.HTTPServer, dist.http) || !in(p.MySQL, dist.mysql) ||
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
	if !strings.Contains(body, `"gitVersion":"`+p.Kube+`"`) || !strings.Contains(body, kubeBuilds[p.Kube][0]) {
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
