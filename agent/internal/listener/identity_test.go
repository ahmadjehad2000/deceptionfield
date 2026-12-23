package listener

import (
	"crypto/tls"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

func at(ip string) netip.Addr { return netip.MustParseAddr(ip) }

func identitiesOf(m *wire.Manifest) *identities {
	s := &identities{}
	s.set(NewPersona(SeedFrom("base"), "ACME", time.Now()), m)
	return s
}

// The most precise identity wins, and without any the agent is one server as
// it always was.
func TestAnIdentityIsPickedByAddressThenListener(t *testing.T) {
	none := identitiesOf(&wire.Manifest{})
	if none.of("smb", at("10.0.0.5")) != none.base || none.of("smb", netip.Addr{}) != none.base {
		t.Fatal("no identities, and not the agent's own persona")
	}
	s := identitiesOf(&wire.Manifest{Identities: []wire.Identity{
		{ID: "files", Addresses: []string{"10.0.0.5"}, WindowsName: "files01", LinuxName: "files-01", Domain: "OTHER"},
		{ID: "db", Listeners: []string{"mysql"}, LinuxName: "db-01"},
		{ID: "both", Addresses: []string{"10.0.0.5"}, Listeners: []string{"hl7"}, LinuxName: "lab-01"},
	}})
	for _, c := range []struct{ listener, address, want string }{
		{"smb", "10.0.0.5", "files-01"}, {"mysql", "10.0.0.5", "files-01"}, {"hl7", "10.0.0.5", "lab-01"},
		{"mysql", "10.0.0.6", "db-01"}, {"smb", "10.0.0.6", s.base.Linux},
	} {
		if got := s.of(c.listener, at(c.address)).Linux; got != c.want {
			t.Errorf("%s at %s is %s, want %s", c.listener, c.address, got, c.want)
		}
	}
	p := s.of("smb", at("10.0.0.5"))
	if p.Host != "FILES01" || p.Domain != "OTHER" || p.DockerName != "files-01" || p.Motd != "" && strings.Contains(p.motdFmt, "%[3]s") && !strings.Contains(p.Motd, "files-01") {
		t.Fatalf("the given names are not all of it: %+v", p.Summary())
	}
	if s.of("smb", at("10.0.0.5")) != p {
		t.Fatal("a second connection met another server")
	}
}

func TestEveryAddressIsAServerOfItsOwn(t *testing.T) {
	s := identitiesOf(&wire.Manifest{PerAddress: true})
	hosts, linux := map[string]bool{}, map[string]bool{}
	for i := 1; i <= 254; i++ {
		p := s.of("smb", at("10.0.0."+strconv.Itoa(i)))
		if p == s.base || p.Domain != "ACME" || len(p.Host) > 15 || netbios(p.Host) != p.Host {
			t.Fatalf("10.0.0.%d is %+v", i, p.Summary())
		}
		hosts[p.Host], linux[p.Linux] = true, true
	}
	if len(hosts) != 254 || len(linux) != 254 {
		t.Fatalf("254 addresses have %d and %d names", len(hosts), len(linux))
	}
	if s.of("smb", at("127.0.0.1")) != s.base || s.of("smb", netip.Addr{}) != s.base {
		t.Fatal("loopback is the host itself")
	}
	// The same after a plan change and after a restart.
	before := s.of("smb", at("10.0.0.7"))
	s.set(s.base, &wire.Manifest{PerAddress: true, Identities: []wire.Identity{{ID: "x", Listeners: []string{"ftp"}}}})
	again := identitiesOf(&wire.Manifest{PerAddress: true}).of("smb", at("10.0.0.7"))
	if after := s.of("smb", at("10.0.0.7")); after.Host != before.Host || after.LastLogin != before.LastLogin || again.Host != before.Host {
		t.Fatal("the server at an address changed")
	}
}

func TestIdentitiesWithoutNamesGetDifferentOnes(t *testing.T) {
	var rows []wire.Identity
	for i := 0; i < 32; i++ {
		rows = append(rows, wire.Identity{ID: "s" + strconv.Itoa(i), Addresses: []string{"10.0.0." + strconv.Itoa(i+1)}})
	}
	rows[31].WindowsName, rows[31].LinuxName = identitiesOf(&wire.Manifest{Identities: rows[:1]}).list[0].persona.Host,
		identitiesOf(&wire.Manifest{Identities: rows[:1]}).list[0].persona.Linux // A name someone chose is that one's.
	s := identitiesOf(&wire.Manifest{Identities: rows})
	seen := map[string]bool{}
	for _, id := range s.list {
		for _, name := range []string{"w/" + id.persona.Host, "l/" + id.persona.Linux} {
			if seen[name] {
				t.Errorf("two servers are called %s", name)
			}
			seen[name] = true
		}
	}
	if s.list[31].persona.Host != netbios(rows[31].WindowsName) {
		t.Fatal("a chosen name was given away")
	}
}

func TestAPlanNeverWidensWhereAnAgentListens(t *testing.T) {
	for _, c := range []struct {
		bind, address string
		want          bool
	}{
		{"0.0.0.0", "10.0.0.5", true}, {"0.0.0.0", "fd00::5", false}, {"::", "fd00::5", true}, {"::", "10.0.0.5", true},
		{"10.0.0.5", "10.0.0.5", true}, {"10.0.0.5", "10.0.0.6", false}, {"127.0.0.1", "10.0.0.5", false}, {"", "10.0.0.5", false},
	} {
		if got := mayListen(c.bind, at(c.address)); got != c.want {
			t.Errorf("bound to %q, %s: %v", c.bind, c.address, got)
		}
	}
}

// Two servers of one agent, each on an address of its own, asked everything
// the fingerprint suite asks: they share no word that would tell they are one,
// and each keeps its certificate over a restart.
func TestTwoServersOfOneAgentShareNothingTelling(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only Linux answers on all of 127.0.0.0/8 unasked")
	}
	KeepKeys(filepath.Join(t.TempDir(), "tls"))
	t.Cleanup(func() { KeepKeys("") })
	addresses := []string{"127.0.0.11", "127.0.0.12", "127.0.0.13", "127.0.0.14", "127.0.0.15", "127.0.0.16"}
	m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{}}
	for i, a := range addresses {
		m.Identities = append(m.Identities, wire.Identity{ID: "s" + strconv.Itoa(i), Addresses: []string{a}})
	}
	for _, name := range ProtocolOrder {
		if protocols[name].stream != nil {
			m.Listeners = append(m.Listeners, wire.Listener{ID: name, Protocol: name, Port: intPtr(0)})
		}
	}
	boot := func() (*Engine, func()) {
		e := New("0.0.0.0", func(wire.Event) {})
		e.anyPort = true
		e.SetDetail(true)
		e.SetCapture(2, "research")
		e.SetPersona(NewPersona(SeedFrom("one agent"), "ACME", time.Now()))
		for id, st := range e.Reconcile(m, 1) {
			if !st.Ready {
				t.Fatalf("%s: %+v", id, st)
			}
		}
		return e, e.Close
	}
	port := func(e *Engine, id string) string {
		_, p, _ := net.SplitHostPort(e.addr(id))
		return p
	}
	e, stop := boot()
	allowed := allowedConstants(t)
	type answer struct {
		label string
		all   []string
	}
	results := make(chan answer)
	asked := 0
	for name, input := range fingerprintProbes() {
		inputs := append([]string{input}, moreProbes()[name]...)
		for i, input := range inputs {
			asked++
			go func(name, label, input string) {
				var all []string
				for _, a := range addresses {
					all = append(all, withoutDate(probeOnce(net.JoinHostPort(a, port(e, name)), input, overTLS[name])))
				}
				results <- answer{label, all}
			}(name, name+"/"+strconv.Itoa(i), input)
		}
	}
	now := time.Now()
	for ; asked > 0; asked-- {
		r := <-results
		name, _, _ := strings.Cut(r.label, "/")
		if r.all[0] == "" {
			t.Errorf("%s said nothing", r.label)
		}
		if _, ok := sameEverywhere[name]; ok {
			continue
		}
		for _, tok := range alikeTokens(r.all) {
			secs, err := strconv.ParseInt(tok, 10, 64)
			clock := err == nil && secs > now.Unix()-600 && secs < now.Unix()+600
			if said, err := time.ParseInLocation("20060102150405", tok, time.Local); err == nil && said.Sub(now).Abs() < 10*time.Minute {
				clock = true
			}
			if tok == "acme.local" { // Their one domain, as servers of one network have.
				continue
			}
			if !clock && !allowed[name][tok] && !allowed["http"][tok] {
				t.Errorf("%s: all six servers say %q", r.label, tok)
			}
		}
	}
	// Certificates: one per server and use, and the same after a restart.
	certificates := func(e *Engine) (out []string) {
		for _, a := range addresses {
			c, err := tls.Dial("tcp", net.JoinHostPort(a, port(e, "kube-api")), &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- our own decoy
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, string(c.ConnectionState().PeerCertificates[0].Raw))
			c.Close()
		}
		return out
	}
	first := certificates(e)
	if slices.Sort(first); len(slices.Compact(slices.Clone(first))) != len(addresses) {
		t.Fatal("two servers share a certificate")
	}
	stop()
	dir := keeper.dir
	KeepKeys(dir) // As a new process does: nothing in memory.
	e, stop = boot()
	defer stop()
	second := certificates(e)
	if slices.Sort(second); !slices.Equal(first, second) {
		t.Fatal("a restart gave a server another certificate")
	}
	files, _ := os.ReadDir(dir)
	for _, f := range files {
		if info, _ := f.Info(); info.Mode().Perm() != 0o600 {
			t.Fatalf("%s is %v", f.Name(), info.Mode())
		}
	}
}

func TestAnEndedCertificateIsMadeAgain(t *testing.T) {
	KeepKeys(t.TempDir())
	t.Cleanup(func() { KeepKeys("") })
	p := NewPersona(5, "", time.Now())
	leaf := func() string {
		c, err := serverTLS("srv", p)
		if err != nil {
			t.Fatal(err)
		}
		return string(c.Certificates[0].Certificate[0])
	}
	first := leaf()
	if leaf() != first {
		t.Fatal("made twice")
	}
	keeper.kept[p.owner("self|srv")].until = time.Now().Add(-time.Hour)
	entries, _ := os.ReadDir(keeper.dir)
	os.WriteFile(filepath.Join(keeper.dir, entries[0].Name()), []byte("not a key"), 0o600)
	if leaf() == first {
		t.Fatal("served after its end")
	}
}

// Listeners on addresses of their own: two on one port, each state its own,
// and one that fails does not take the other down.
func TestListenersOnAddressesOfTheirOwn(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only Linux answers on all of 127.0.0.0/8 unasked")
	}
	free, err := net.Listen("tcp", "127.0.0.21:0")
	if err != nil {
		t.Fatal(err)
	}
	port := free.Addr().(*net.TCPAddr).Port
	free.Close()
	hits := make(chan wire.Event, 16)
	e := New("0.0.0.0", func(ev wire.Event) { hits <- ev })
	defer e.Close()
	e.SetDetail(true)
	e.SetCapture(2, "standard")
	on := func(id, proto string, addresses ...string) wire.Listener {
		return wire.Listener{ID: id, Protocol: proto, Port: intPtr(port), ListenOn: addresses}
	}
	says := func(address string) string {
		return probeOnce(net.JoinHostPort(address, strconv.Itoa(port)), "", false)
	}
	states := e.Reconcile(&wire.Manifest{Listeners: []wire.Listener{on("ftp", "ftp", "127.0.0.21", "127.0.0.22"), on("mail", "smtp", "127.0.0.23")}}, 1)
	if !states["ftp"].Ready || !states["mail"].Ready || *states["ftp"].Port != port {
		t.Fatalf("%+v", states)
	}
	if !strings.Contains(says("127.0.0.21"), "vsFTPd") || !strings.Contains(says("127.0.0.22"), "vsFTPd") || !strings.Contains(says("127.0.0.23"), "ESMTP") {
		t.Fatal("not each on its own")
	}
	if got := says("127.0.0.24"); got != "" {
		t.Fatalf("an address nobody asked for answers %q", got)
	}
	if ev := <-hits; ev.Listener != "ftp" || ev.Detail.Stream.Local != "127.0.0.21" {
		t.Fatalf("%+v", ev)
	}
	// One address is not the host's: said, and the other still serves.
	states = e.Reconcile(&wire.Manifest{Listeners: []wire.Listener{on("ftp", "ftp", "127.0.0.21", "203.0.113.9")}}, 2)
	if st := states["ftp"]; st.Ready || !strings.HasSuffix(st.Reason, " on 203.0.113.9") || len(st.Reason) > 80 {
		t.Fatalf("%+v", st)
	}
	if !strings.Contains(says("127.0.0.21"), "vsFTPd") || says("127.0.0.22") != "" || says("127.0.0.23") != "" {
		t.Fatal("the working address went down, or a dropped one still answers")
	}
	if _, ok := e.Reached()["ftp"]; !ok {
		t.Fatal("dropping one address forgot when the listener was reached")
	}
	// From addresses to all of them and back, on the same port.
	for i, addresses := range [][]string{nil, {"127.0.0.21"}, nil} {
		if st := e.Reconcile(&wire.Manifest{Listeners: []wire.Listener{on("ftp", "ftp", addresses...)}}, 3+i)["ftp"]; !st.Ready {
			t.Fatalf("%v: %+v", addresses, st)
		}
	}
	if !strings.Contains(says("127.0.0.25"), "vsFTPd") {
		t.Fatal("not on every address again")
	}
	// An agent told to use one address is not moved off it by a plan.
	bound := New("127.0.0.31", func(wire.Event) {})
	defer bound.Close()
	if st := bound.Reconcile(&wire.Manifest{Listeners: []wire.Listener{on("x", "ftp", "127.0.0.32")}}, 1)["x"]; st.Ready || !strings.HasPrefix(st.Reason, reasonAddress) {
		t.Fatalf("%+v", st)
	}
}

func TestTheReportSaysWhoEachIdentityIs(t *testing.T) {
	old := ownAddresses
	t.Cleanup(func() { ownAddresses = old })
	ownAddresses = func() []netip.Addr { return []netip.Addr{at("10.0.0.5"), at("10.0.0.6")} }
	e := New("127.0.0.1", func(wire.Event) {})
	defer e.Close()
	if got := e.Identities(); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	e.Reconcile(&wire.Manifest{PerAddress: true, Identities: []wire.Identity{{ID: "files", Addresses: []string{"10.0.0.5"}, LinuxName: "files-01"}}}, 1)
	got := e.Identities()
	if len(got) != 2 || got[0].ID != "files" || got[0].LinuxHost != "files-01" || got[1].Address != "10.0.0.6" || got[1].OS == "" {
		t.Fatalf("%+v", got)
	}
	// Another persona from the manager gives every identity another one.
	e.SetPersona(NewPersona(99, "NEWDOM", time.Now()))
	if again := e.Identities(); again[1].Domain != "NEWDOM" || again[1] == got[1] {
		t.Fatalf("%+v", again)
	}
}

func TestTheSMBServerKeepsItsGUID(t *testing.T) {
	a, b := NewPersona(1, "", time.Now()), NewPersona(2, "", time.Now())
	if a.stream("smb/guid").hex(16) != a.stream("smb/guid").hex(16) || a.stream("smb/guid").hex(16) == b.stream("smb/guid").hex(16) {
		t.Fatal("the GUID is not one per server")
	}
}

// The systems the manager offers (contracts.SYSTEMS), each as what it is.
func TestAnIdentityIsTheSystemItIsGiven(t *testing.T) {
	for os, want := range map[string]string{"ubuntu-22.04": "Ubuntu 22.04", "ubuntu-24.04": "Ubuntu 24.04", "debian-12": "Debian GNU/Linux 12",
		"rocky-9": "Rocky Linux 9", "windows-2016": "Windows Server 2016", "windows-2019": "Windows Server 2019", "windows-2022": "Windows Server 2022"} {
		for i := range 8 { // Whatever would have been drawn.
			s := identitiesOf(&wire.Manifest{Identities: []wire.Identity{{ID: "dc-" + strconv.Itoa(i), Addresses: []string{"10.0.0.5"}, WindowsName: "DC-01", OS: os}}})
			p := s.of("ldap", at("10.0.0.5"))
			if !strings.HasPrefix(p.OS, want) || p.Host != "DC-01" {
				t.Fatalf("%s is %q called %s", os, p.OS, p.Host)
			}
			if !p.windows() {
				continue
			}
			if p.Linux != "dc-01" || p.ttlFor("http") != 128 || p.pgVersion() != p.Postgres {
				t.Fatalf("one machine, two stories: %s %d %s", p.Linux, p.ttlFor("http"), p.pgVersion())
			}
			for _, said := range []string{p.MySQL, p.PostgresLong, p.HTTPServer, p.Kernel, p.Motd, p.Issue} {
				for _, tell := range []string{"ubuntu", "debian", "linux", "deb12", "rocky"} {
					if strings.Contains(strings.ToLower(said), tell) {
						t.Fatalf("a Windows server says %q", said)
					}
				}
			}
		}
	}
	builds := map[uint16]string{14393: "windows-2016", 17763: "windows-2019", 20348: "windows-2022"}
	for _, build := range winBuilds {
		if windowsServers[builds[build]].build != build {
			t.Errorf("no system for Windows build %d", build)
		}
	}
}

// Without a system, everything is drawn as it was before one could be given.
func TestAnIdentityWithoutASystemIsWhatItWas(t *testing.T) {
	now := time.Now()
	for i := range uint64(20) {
		if a, b := NewPersona(i, "ACME", now), newPersonaOf(i, "ACME", "", now); a.OS != b.OS || a.Host != b.Host || a.MySQL != b.MySQL {
			t.Fatal("the draw moved")
		}
		a, b := NewPersona(i, "ACME", now), newPersonaOf(i, "ACME", "debian-12", now)
		if a.WinBuild != b.WinBuild && a.OS == b.OS {
			t.Fatal("the same system, and another draw")
		}
	}
}
