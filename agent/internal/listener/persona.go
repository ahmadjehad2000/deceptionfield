package listener

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// A Persona is who this agent's decoys say they are: the OS, the versions of
// the services they claim, host and domain names, how long the host has been
// up and who signed in last. Each agent gets its own, drawn from a seed (the
// manager's, else one from the agent's credential), so no two deployments
// answer alike: a version string or host name that every deployment shared
// would mark them all as decoys (docs/fingerprinting.md).
//
// The versions come from curated tables of real releases, chosen so that one
// persona is consistent: an Ubuntu 22.04 host claims Ubuntu 22.04's kernel,
// OpenSSH, nginx, MySQL and PostgreSQL. They are plausible, not the newest.
type Persona struct {
	origin Origin // see Origin
	Seed   uint64
	Domain string // NetBIOS domain, upper case, at most 15 characters
	Host   string // NetBIOS host name of the Windows-protocol decoys
	Linux  string // host name of the Linux-protocol decoys, lower case

	OS           string // PRETTY_NAME
	OSID         string // os-release ID
	OSVersion    string // os-release VERSION_ID
	Kernel       string // uname -r
	KernelBuild  string // uname -v
	ProcVersion  string // /proc/version
	SSH          string // OpenSSH version, as in an SSH banner (no "SSH-2.0-")
	HTTPServer   string // the Server header of the web decoys
	MySQL        string
	Redis        string
	Postgres     string // server_version
	PostgresLong string // version()
	Memcached    string
	FTP          string // the FTP greeting, without its code
	SMTP         string // what follows "ESMTP" in the SMTP greeting
	POP3         string // the POP3 greeting, without "+OK "
	Mongo        string
	Elastic      string
	Docker       string
	Kube         string
	Asterisk     string
	Issue        string // the pre-login banner (/etc/issue)
	Motd         string // what the shell prints after signing in, before "Last login"
	motdFmt      string
	CPU          string    // /proc/cpuinfo model name
	WinBuild     uint16    // the Windows build the NTLM decoys claim
	MSSQL        [3]int    // major, minor, build of the SQL Server decoy
	Printer      [3]string // name, make and model, location
	ADB          string    // the ADB decoy's device banner
	GPU          string    // the AI decoys' GPU
	VRAM         int64     // its memory, bytes
	Comfy        string    // ComfyUI version
	Python       string    // the Python ComfyUI runs on
	Pulled       time.Time // when the Ollama models were pulled
	Served       string    // the model the OpenAI-compatible decoy serves
	ServedLen    int       // its context length

	ESNode, ESCluster, ESUUID string
	DockerID, DockerName      string
	KubeCommit, MongoGit      string

	UptimeDays int
	LastLogin  time.Time // the previous sign-in the shell greets with
	LoginFrom  string    // the address it came from, private
	Admin      string    // the admin account in /home
	PIDs       [3]int    // nginx, mysqld and the shell's process ids
	TTL        int       // IP TTL of the Linux-protocol decoys; Windows-protocol ones use 128

	// Drawn last, so personas drawn before these existed keep every earlier
	// value (WIRE-031: values the token check found alike on every deployment).
	RedisKeys int    // keys in Redis db0
	MemLimit  int64  // memcached's -m, bytes
	Aiohttp   string // the aiohttp ComfyUI's Server header names
	Models    int    // the Ollama models pulled: ollamaModels[Models]
	// Drawn after those, for the same reason (0.2.4).
	DBs        [2]string // the MySQL decoy's own databases
	HL7App     string    // the application an HL7 acknowledgement comes from (MSH-3)
	HL7Site    string    // its facility (MSH-4)
	HL7Control int       // its first message control number

	// own is set for one of several servers of an agent (identity.go): its
	// mail server greets with its own host name, where a lone one is "mail".
	own bool
}

type distro struct {
	os, id, version             string
	kernels                     []kernel
	compiler                    string // as /proc/version names it
	ssh, http                   []string
	mysql, redis, pg, memcached []string
	pgLong                      string
	ftp, smtp, pop3             string
	issue, motd                 string // motd: %[1]s OS, %[2]s kernel, %[3]s host, %[4]s build
}

// kernel is a real build of a kernel, as its package holds it: uname -r, who
// built it, and uname -v. A build date is a fact anyone can look up, so none
// is made up.
type kernel struct{ release, by, build string }

// distros are real releases with versions from their own package archives.
var distros = []distro{
	{os: "Ubuntu 22.04.4 LTS", id: "ubuntu", version: "22.04",
		kernels: []kernel{
			{"5.15.0-105-generic", "buildd@lcy02-amd64-007", "#115-Ubuntu SMP Mon Apr 15 09:52:04 UTC 2024"},
			{"5.15.0-107-generic", "buildd@lcy02-amd64-012", "#117-Ubuntu SMP Fri Apr 26 12:26:49 UTC 2024"},
			{"5.15.0-112-generic", "buildd@lcy02-amd64-051", "#122-Ubuntu SMP Thu May 23 07:48:21 UTC 2024"},
			{"5.15.0-117-generic", "buildd@lcy02-amd64-102", "#127-Ubuntu SMP Fri Jul 5 20:13:28 UTC 2024"}},
		compiler: "gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38", ssh: []string{"OpenSSH_8.9p1 Ubuntu-3ubuntu0.7", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"},
		http:  []string{"nginx/1.18.0 (Ubuntu)", "Apache/2.4.52 (Ubuntu)"},
		mysql: []string{"8.0.36-0ubuntu0.22.04.1", "8.0.37-0ubuntu0.22.04.3", "8.0.39-0ubuntu0.22.04.1"},
		redis: []string{"6.0.16"}, pg: []string{"14.11", "14.12", "14.13"}, memcached: []string{"1.6.14"},
		pgLong: "PostgreSQL %s (Ubuntu %s-0ubuntu0.22.04.1) on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, 64-bit",
		ftp:    "(vsFTPd 3.0.5)", smtp: "ESMTP Postfix (Ubuntu)", pop3: "Dovecot (Ubuntu) ready.",
		issue: "Ubuntu 22.04.4 LTS", motd: ubuntuMotd},
	{os: "Ubuntu 24.04.1 LTS", id: "ubuntu", version: "24.04",
		kernels: []kernel{
			{"6.8.0-41-generic", "buildd@lcy02-amd64-100", "#41-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug  2 20:41:06 UTC 2024"},
			{"6.8.0-45-generic", "buildd@lcy02-amd64-115", "#45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024"},
			{"6.8.0-48-generic", "buildd@lcy02-amd64-010", "#48-Ubuntu SMP PREEMPT_DYNAMIC Fri Sep 27 14:04:52 UTC 2024"},
			{"6.8.0-49-generic", "buildd@lcy02-amd64-028", "#49-Ubuntu SMP PREEMPT_DYNAMIC Mon Nov  4 02:06:24 UTC 2024"}},
		compiler: "x86_64-linux-gnu-gcc-13 (Ubuntu 13.2.0-23ubuntu4) 13.2.0, GNU ld (GNU Binutils for Ubuntu) 2.42", ssh: []string{"OpenSSH_9.6p1 Ubuntu-3ubuntu13.4", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"},
		http:  []string{"nginx/1.24.0 (Ubuntu)", "Apache/2.4.58 (Ubuntu)"},
		mysql: []string{"8.0.39-0ubuntu0.24.04.2", "8.0.40-0ubuntu0.24.04.1"},
		redis: []string{"7.0.15"}, pg: []string{"16.3", "16.4"}, memcached: []string{"1.6.24"},
		pgLong: "PostgreSQL %s (Ubuntu %s-0ubuntu0.24.04.1) on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 13.2.0-23ubuntu4) 13.2.0, 64-bit",
		ftp:    "(vsFTPd 3.0.5)", smtp: "ESMTP Postfix (Ubuntu)", pop3: "Dovecot (Ubuntu) ready.",
		issue: "Ubuntu 24.04.1 LTS", motd: ubuntuMotd},
	{os: "Debian GNU/Linux 12 (bookworm)", id: "debian", version: "12",
		kernels: []kernel{
			{"6.1.0-21-amd64", debianBuild, "#1 SMP PREEMPT_DYNAMIC Debian 6.1.90-1 (2024-05-03)"},
			{"6.1.0-23-amd64", debianBuild, "#1 SMP PREEMPT_DYNAMIC Debian 6.1.99-1 (2024-07-15)"},
			{"6.1.0-25-amd64", debianBuild, "#1 SMP PREEMPT_DYNAMIC Debian 6.1.106-3 (2024-08-26)"},
			{"6.1.0-26-amd64", debianBuild, "#1 SMP PREEMPT_DYNAMIC Debian 6.1.112-1 (2024-09-30)"}},
		compiler: "gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40", ssh: []string{"OpenSSH_9.2p1 Debian-2+deb12u2", "OpenSSH_9.2p1 Debian-2+deb12u3"},
		http:  []string{"nginx/1.22.1", "Apache/2.4.62 (Debian)"},
		mysql: []string{"10.11.6-MariaDB-0+deb12u1", "8.0.39"},
		redis: []string{"7.0.15"}, pg: []string{"15.7", "15.8"}, memcached: []string{"1.6.18"},
		pgLong: "PostgreSQL %s (Debian %s-0+deb12u1) on x86_64-pc-linux-gnu, compiled by gcc (Debian 12.2.0-14) 12.2.0, 64-bit",
		ftp:    "(vsFTPd 3.0.3)", smtp: "ESMTP Postfix (Debian/GNU)", pop3: "Dovecot (Debian) ready.",
		issue: "Debian GNU/Linux 12", motd: debianMotd},
	{os: "Rocky Linux 9.4 (Blue Onyx)", id: "rocky", version: "9.4",
		kernels: []kernel{
			{"5.14.0-427.13.1.el9_4.x86_64", rockyBuild, "#1 SMP PREEMPT_DYNAMIC Wed May 1 19:11:28 UTC 2024"},
			{"5.14.0-427.22.1.el9_4.x86_64", rockyBuild, "#1 SMP PREEMPT_DYNAMIC Wed Jun 19 17:35:04 UTC 2024"},
			{"5.14.0-427.33.1.el9_4.x86_64", rockyBuild, "#1 SMP PREEMPT_DYNAMIC Wed Aug 28 17:34:59 UTC 2024"}},
		compiler: "gcc (GCC) 11.4.1 20231218 (Red Hat 11.4.1-3), GNU ld version 2.35.2-43.el9", ssh: []string{"OpenSSH_8.7"},
		http:  []string{"Apache/2.4.57 (Rocky Linux)", "nginx/1.20.1"},
		mysql: []string{"8.0.36", "8.0.37"},
		redis: []string{"6.2.7"}, pg: []string{"13.14", "13.16"}, memcached: []string{"1.6.9"},
		pgLong: "PostgreSQL %s on x86_64-redhat-linux-gnu, compiled by gcc (GCC) 11.4.1 20231218 (Red Hat 11.4.1-3), 64-bit",
		ftp:    "(vsFTPd 3.0.5)", smtp: "ESMTP Postfix", pop3: "Dovecot ready.",
		issue: "Rocky Linux 9.4 (Blue Onyx)\r\nKernel %[2]s on an x86_64", motd: ""},
}

const (
	debianBuild = "debian-kernel@lists.debian.org"
	rockyBuild  = "mockbuild@iad1-prod-build001.bld.equ.rockylinux.org"

	ubuntuMotd = "Welcome to %[1]s (GNU/Linux %[2]s x86_64)\r\n\r\n * Documentation:  https://help.ubuntu.com\r\n * Management:     https://landscape.canonical.com\r\n * Support:        https://ubuntu.com/pro\r\n\r\n"
	debianMotd = "Linux %[3]s %[2]s %[4]s x86_64\r\n\r\nThe programs included with the Debian GNU/Linux system are free software;\r\nthe exact distribution terms for each program are described in the\r\nindividual files in /usr/share/doc/*/copyright.\r\n\r\nDebian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent\r\npermitted by applicable law.\r\n"
)

var (
	cpus = []string{"Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz", "Intel(R) Xeon(R) Silver 4210R CPU @ 2.40GHz",
		"Intel(R) Xeon(R) Gold 6230 CPU @ 2.10GHz", "AMD EPYC 7302P 16-Core Processor", "AMD EPYC 7543 32-Core Processor",
		"Intel(R) Xeon(R) E-2236 CPU @ 3.40GHz"}
	winBuilds = []uint16{14393, 17763, 20348} // Server 2016, 2019, 2022
	sqlBuilds = [][3]int{{15, 0, 4375}, {15, 0, 4385}, {16, 0, 4135}, {16, 0, 4145}}
	printers  = [][2]string{{"HP-LaserJet-M507", "HP LaserJet Enterprise M507"}, {"HP-LaserJet-M611", "HP LaserJet Enterprise M611"},
		{"Brother-MFC-L8900CDW", "Brother MFC-L8900CDW series"}, {"KM-bizhub-C300i", "KONICA MINOLTA bizhub C300i"},
		{"Xerox-VersaLink-C405", "Xerox VersaLink C405"}, {"Canon-iR-ADV-C5535", "Canon iR-ADV C5535"}}
	gpus = []struct {
		name string
		vram int64
	}{{"NVIDIA GeForce RTX 4090", 25386352640}, {"NVIDIA GeForce RTX 3090", 25438126080},
		{"NVIDIA RTX A6000", 51033931776}, {"NVIDIA GeForce RTX 4080", 17170956288}, {"NVIDIA L4", 23580639232}}
	comfyVersions = []string{"0.3.10", "0.3.12", "0.3.18", "0.3.26"}
	pythons       = []string{"3.10.12", "3.11.9", "3.12.3"}
	adbDevices    = []string{
		"ro.product.name=sabrina_prod_stable;ro.product.model=Chromecast;ro.product.device=sabrina;",
		"ro.product.name=SHIELD Android TV;ro.product.model=SHIELD Android TV;ro.product.device=mdarcy;",
		"ro.product.name=rk3588_box;ro.product.model=X88 PRO 20;ro.product.device=rk3588_box;",
		"ro.product.name=p212;ro.product.model=X96 Mini;ro.product.device=p212;",
	}
)

var (
	databases = []string{"crm", "billing", "app", "orders", "inventory", "intranet", "reporting", "hr", "wordpress", "payments",
		"tickets", "warehouse", "production", "customers", "analytics"}
	hl7Engines = []string{"MIRTH", "RHAPSODY", "CLOVERLEAF", "ENSEMBLE", "LIS", "RIS", "ADT", "HIS", "PACS", "LABGW", "IE", "ORU_RCV"}
	hl7Sites   = []string{"MAIN", "HOSP", "LAB", "RAD", "CLINIC", "EAST", "WEST", "NORTH", "CENTRAL", "REGIONAL", "GENERAL", "OPD"}

	mongoVersions   = []string{"6.0.12", "6.0.16", "7.0.12", "7.0.14"}
	elasticVersions = []string{"7.17.18", "7.17.22", "8.11.4", "8.13.4", "8.15.2"}
	dockerVersions  = []string{"24.0.7", "25.0.5", "26.1.4", "27.2.1"}
	kubeVersions    = []string{"v1.28.12", "v1.29.7", "v1.30.4", "v1.31.1"}
	asteriskVers    = []string{"18.20.2", "18.24.1", "20.8.1", "20.9.3"}
	windowsRoles    = []string{"FS", "FILE", "SRV", "NAS", "APP", "SQL", "DATA", "SHARE", "BKP"}
	linuxRoles      = []string{"web", "app", "db", "srv", "api", "build", "files", "backup", "mail", "ci"}
	esClusters      = []string{"prod-search", "search", "logs", "es-prod", "elk", "observability", "catalog"}
	domainWords     = []string{"CORP", "AD", "HQ", "INTRA", "LAN", "OFFICE", "INTERNAL"}
	privateNets     = []string{"10.%d.%d.%d", "192.168.%[2]d.%[3]d", "172.16.%[2]d.%[3]d"}
)

// seedFrom turns any text (the manager's seed, or a credential) into a seed.
func SeedFrom(text string) uint64 {
	sum := sha256.Sum256([]byte("deceptionfield.persona:" + text))
	return binary.BigEndian.Uint64(sum[:8])
}

// draw is a small deterministic stream of choices from one seed.
type draw struct{ state [32]byte }

func (d *draw) next() uint64 {
	d.state = sha256.Sum256(d.state[:])
	return binary.BigEndian.Uint64(d.state[:8])
}

func (d *draw) n(limit int) int { return int(d.next() % uint64(limit)) }

func (d *draw) pick(from []string) string { return from[d.n(len(from))] }

func (d *draw) hex(bytes int) string {
	var out []byte
	for len(out) < bytes {
		v := d.next()
		out = binary.BigEndian.AppendUint64(out, v)
	}
	return hex.EncodeToString(out[:bytes])
}

// id is n characters of an Elasticsearch id.
func (d *draw) id(n int) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[d.n(len(alphabet))]
	}
	return string(b)
}

// stream is a stream of choices for one use, the same each time it is asked
// for. New choices come from one of these rather than from NewPersona's own
// draw, whose order every earlier value depends on.
func (p *Persona) stream(use string) *draw {
	return &draw{state: sha256.Sum256([]byte(fmt.Sprintf("%d/%s", p.Seed, use)))}
}

// NewPersona draws the persona of a seed. domain, when not empty, is the
// client's NetBIOS domain from the manager; now dates the last sign-in.
func NewPersona(seed uint64, domain string, now time.Time) *Persona {
	p := newPersonaOf(seed, domain, "", now)
	p.origin = Origin{Seed: seed, Domain: domain, Now: now}
	return p
}

// newPersonaOf is a persona of the system `os` (contracts.SYSTEMS), or of a
// drawn one without it. Everything else is drawn as it would have been.
func newPersonaOf(seed uint64, domain, os string, now time.Time) *Persona {
	d := &draw{}
	binary.BigEndian.PutUint64(d.state[:8], seed)
	dist := distros[d.n(len(distros))]
	for _, one := range distros {
		if major, _, _ := strings.Cut(one.version, "."); os == one.id+"-"+one.version || os == one.id+"-"+major {
			dist = one
		}
	}
	p := &Persona{Seed: seed, OS: dist.os, OSID: dist.id, OSVersion: dist.version}
	k := dist.kernels[d.n(len(dist.kernels))]
	p.Kernel, p.KernelBuild = k.release, k.build
	p.ProcVersion = "Linux version " + k.release + " (" + k.by + ") (" + dist.compiler + ") " + k.build
	d.n(200) // Drawn for a build date once: what follows must stay as it was.
	d.n(40)
	p.SSH, p.HTTPServer = d.pick(dist.ssh), d.pick(dist.http)
	p.MySQL, p.Redis, p.Memcached = d.pick(dist.mysql), d.pick(dist.redis), d.pick(dist.memcached)
	p.Postgres = d.pick(dist.pg)
	if strings.Count(dist.pgLong, "%s") == 2 {
		p.PostgresLong = fmt.Sprintf(dist.pgLong, p.Postgres, p.Postgres)
	} else {
		p.PostgresLong = fmt.Sprintf(dist.pgLong, p.Postgres)
	}
	p.FTP, p.SMTP, p.POP3 = dist.ftp, dist.smtp, dist.pop3
	p.Mongo, p.Elastic, p.Docker = d.pick(mongoVersions), d.pick(elasticVersions), d.pick(dockerVersions)
	p.Kube, p.Asterisk = d.pick(kubeVersions), d.pick(asteriskVers)

	p.Domain = netbios(domain)
	if p.Domain == "" {
		p.Domain = d.pick(domainWords)
	}
	p.Host = fmt.Sprintf("%s%02d", d.pick(windowsRoles), 1+d.n(24))
	if d.n(3) == 0 {
		p.Host = netbios(p.Domain[:min(len(p.Domain), 4)] + "-" + p.Host)
	}
	p.Linux = fmt.Sprintf("%s-%02d", d.pick(linuxRoles), 1+d.n(12))
	if d.n(2) == 0 {
		p.Linux = strings.ReplaceAll(p.Linux, "-", "")
	}

	p.ESNode = fmt.Sprintf("es-%s-%02d", []string{"data", "node", "master", "hot"}[d.n(4)], 1+d.n(6))
	p.ESCluster, p.ESUUID = d.pick(esClusters), d.hex(16)
	p.DockerID = strings.ToUpper(d.hex(36))
	p.DockerName = p.Linux
	p.KubeCommit, p.MongoGit = kubeBuilds[p.Kube].commit, mongoBuilds[p.Mongo]

	p.CPU, p.WinBuild, p.MSSQL = d.pick(cpus), winBuilds[d.n(len(winBuilds))], sqlBuilds[d.n(len(sqlBuilds))]
	model := printers[d.n(len(printers))]
	p.Printer = [3]string{model[0], model[1], fmt.Sprintf("%s floor, %s", []string{"Ground", "1st", "2nd", "3rd", "4th", "5th"}[d.n(6)],
		d.pick([]string{"finance", "reception", "HR", "sales", "engineering", "legal", "operations", "print room"}))}
	p.Printer[0] += fmt.Sprintf("-%d%c", 1+d.n(4), 'A'+rune(d.n(6)))
	p.ADB = d.pick(adbDevices)
	gpu := gpus[d.n(len(gpus))]
	p.GPU, p.VRAM, p.Comfy, p.Python = gpu.name, gpu.vram, d.pick(comfyVersions), d.pick(pythons)
	p.Served = d.pick([]string{"meta-llama/Meta-Llama-3.1-8B-Instruct", "Qwen/Qwen2.5-7B-Instruct",
		"mistralai/Mistral-7B-Instruct-v0.3", "meta-llama/Llama-3.2-3B-Instruct", "Qwen/Qwen2.5-Coder-7B-Instruct"})
	p.ServedLen = []int{8192, 16384, 32768}[d.n(3)]
	p.Pulled = now.Add(-time.Duration(240+d.n(4000)) * time.Hour).Truncate(time.Millisecond).UTC()
	p.Issue = strings.ReplaceAll(dist.issue, "%[2]s", p.Kernel)
	p.motdFmt = dist.motd
	p.Motd = p.motdFor(p.Linux)
	p.UptimeDays = 3 + d.n(180)
	p.LastLogin = now.Add(-time.Duration(2+d.n(240)) * time.Hour).Add(-time.Duration(d.n(3600)) * time.Second).UTC()
	net := d.pick(privateNets)
	p.LoginFrom = fmt.Sprintf(net, d.n(32), 1+d.n(30), 2+d.n(250))
	p.Admin = d.pick([]string{"ops", "admin", "deploy", "sysadmin", "devops", "it", "svc-backup", "jenkins"})
	p.PIDs = [3]int{600 + d.n(600), 900 + d.n(900), 1800 + d.n(30000)}
	p.TTL = 64
	p.RedisKeys = 2 + d.n(400)
	p.MemLimit = int64(64<<20) << d.n(5) // 64 MB (the package default) to 1 GB
	p.Aiohttp = d.pick([]string{"3.9.5", "3.10.10", "3.10.11", "3.11.11", "3.11.13"})
	p.Models = d.n(len(ollamaModels))
	db := d.n(len(databases))
	p.DBs = [2]string{databases[db], databases[(db+1+d.n(len(databases)-1))%len(databases)]}

	p.HL7App = d.pick(hl7Engines)
	p.HL7Site = d.pick(hl7Sites)
	if d.n(3) == 0 {
		p.HL7Site = fmt.Sprintf("%s%02d", p.HL7Site, 1+d.n(9))
	}
	p.HL7Control = 10000 + d.n(9000000)
	if w, ok := windowsServers[os]; ok {
		p.beWindows(w)
	}
	return p
}

type windowsServer struct {
	name  string
	build uint16
}

var windowsServers = map[string]windowsServer{
	"windows-2016": {"Windows Server 2016 Standard", 14393},
	"windows-2019": {"Windows Server 2019 Standard", 17763},
	"windows-2022": {"Windows Server 2022 Standard", 20348},
}

// beWindows makes the persona a Windows server's. The manager refuses one
// that also has a decoy only Linux serves (contracts.LINUX_ONLY), so those
// keep what was drawn.
func (p *Persona) beWindows(w windowsServer) {
	p.OS, p.OSID, p.OSVersion, p.WinBuild = w.name, "windows", fmt.Sprintf("10.0.%d", w.build), w.build
	p.Kernel, p.KernelBuild, p.Issue, p.Motd, p.motdFmt = p.OSVersion, "", "", "", ""
	p.TTL, p.HTTPServer = 128, "Microsoft-IIS/10.0"
	p.MySQL, _, _ = strings.Cut(p.MySQL, "-")
	if strings.HasPrefix(p.MySQL, "10.") { // A MariaDB drawn for Debian.
		p.MySQL += "-MariaDB"
	}
	p.PostgresLong = "PostgreSQL " + p.Postgres + ", compiled by Visual C++ build 1940, 64-bit"
	p.Linux = strings.ToLower(p.Host) // One machine, one name.
}

func (p *Persona) windows() bool { return p.OSID == "windows" }

// netbios is name as a NetBIOS name: upper-case letters, digits and hyphens,
// at most 15 characters.
func netbios(name string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(name) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		}
		if b.Len() == 15 {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}

// lan is a private address near the one the last sign-in came from.
// objectUID is the uid of a cluster object this persona's API server has
// had since it was installed: a UUIDv4 from the seed, the same on every
// request, different on every deployment.
func (p *Persona) objectUID(kind string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d/uid/%s", p.Seed, kind)))
	sum[6] = sum[6]&0x0f | 0x40
	sum[8] = sum[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

func (p *Persona) lan(last int) string {
	if i := strings.LastIndexByte(p.LoginFrom, '.'); i > 0 {
		return p.LoginFrom[:i+1] + fmt.Sprint(last)
	}
	return p.LoginFrom
}

// motdFor is the message of the day of host.
func (p *Persona) motdFor(host string) string {
	if p.motdFmt == "" {
		return ""
	}
	return fmt.Sprintf(p.motdFmt, p.OS, p.Kernel, host, p.KernelBuild)
}

// pgVersion is PostgreSQL's server_version parameter: version() up to " on".
func (p *Persona) pgVersion() string {
	v := strings.TrimPrefix(p.PostgresLong, "PostgreSQL ")
	if i := strings.Index(v, " on "); i > 0 {
		return v[:i]
	}
	return p.Postgres
}

// lastLogin is the shell's "Last login" line.
func (p *Persona) lastLogin() string {
	return "Last login: " + p.LastLogin.Format("Mon Jan _2 15:04:05 2006") + " from " + p.LoginFrom
}

// Summary is what the agent reports of its persona, for the console.
func (p *Persona) Summary() map[string]string {
	return map[string]string{"os": p.OS, "kernel": p.Kernel, "domain": p.Domain, "host": p.Host,
		"linux_host": p.Linux, "ssh": p.SSH, "http": p.HTTPServer, "mysql": p.MySQL, "postgres": p.Postgres,
		"redis": p.Redis}
}

// windowsProtocols pretend to be a Windows host: they answer with its TTL.
var windowsProtocols = map[string]bool{"smb": true, "rdp": true, "mssql": true, "ldap": true}

// ttlFor is the IP TTL a listener of protocol answers with.
func (p *Persona) ttlFor(protocol string) int {
	if windowsProtocols[protocol] {
		return 128
	}
	return p.TTL
}

// greetJitter bounds the random wait before a connection's first answer: a
// decoy that answered every handshake in the same few microseconds would be
// told apart from a loaded server by its timing alone. Tests set it to zero.
var greetJitter = [2]time.Duration{3 * time.Millisecond, 28 * time.Millisecond}

func greetWait() {
	low, high := greetJitter[0], greetJitter[1]
	if high <= 0 {
		return
	}
	var b [8]byte
	rand.Read(b[:])
	time.Sleep(low + time.Duration(binary.BigEndian.Uint64(b[:])%uint64(high-low+1)))
}

// mongoBuilds are the commits of the MongoDB releases a persona may claim, from
// MongoDB's own list (downloads.mongodb.org/full.json). Never put an invented
// one here: anybody can look them up.
var mongoBuilds = map[string]string{
	"6.0.12": "21e6e8e11a45dfbdb7ca6cf95fa8c5f859e2b118",
	"6.0.16": "1bbe71e91a41b097b19d036dee47b861b3f27181",
	"7.0.12": "b6513ce0781db6818e24619e8a461eae90bc94fc",
	"7.0.14": "ce59cfc6a3c5e5c067dca0d30697edd68d4f5188",
}

// dockerID is a Docker daemon id: twelve groups of four base-32 characters.
func dockerID(upper string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	var groups []string
	for i := 0; i+4 <= len(upper) && len(groups) < 12; i += 4 {
		g := make([]byte, 4)
		for k := range g {
			g[k] = alphabet[int(upper[i+k])%len(alphabet)]
		}
		groups = append(groups, string(g))
	}
	return strings.Join(groups, ":")
}
