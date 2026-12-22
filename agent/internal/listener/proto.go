package listener

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// Protocol decoys. Each speaks just enough of its protocol to read who is
// signing in and how the client speaks, then refuses, and reports the
// connection as one connect/accepted event with a version 2 detail when it
// ends. With research capture some keep the client talking (a fake shell,
// Redis and MySQL answers) and record what it did.
//
// Every read is bounded (protoReadMax per message, protoRounds messages) and
// every connection has a deadline (protoLife), so a client can neither hold a
// decoy nor make it allocate. No decoy ever connects out.
const (
	protoReadMax  = 64 << 10
	protoRounds   = 8
	researchRound = 64
	protoLife     = 30 * time.Second
	researchLife  = 120 * time.Second
)

var errLimit = errors.New("protocol decoy limit")

// protocol is how one protocol decoy is served: a stream, or packets (UDP).
type protocol struct {
	stream func(cv *conv, h hit) *wire.Detail
	packet func(data []byte, peer net.Addr, reply func([]byte), p *Persona) *wire.Detail
}

// protocols are the protocol decoys this agent serves; their names are agent
// capabilities (agent.Capabilities) and contracts.SERVICE_PROTOCOLS.
var protocols = map[string]protocol{
	"smb":      {stream: serveSMB},
	"rdp":      {stream: serveRDP},
	"ldap":     {stream: serveLDAP},
	"mssql":    {stream: serveMSSQL},
	"mysql":    {stream: serveMySQL},
	"redis":    {stream: serveRedis},
	"telnet":   {stream: serveTelnet},
	"ftp":      {stream: serveFTP},
	"snmp":     {packet: serveSNMP},
	"vnc":      {stream: serveVNC},
	"git":      {stream: serveGit},
	"kube-api": {stream: serveKubeAPI},
	// Data stores, containers and devices.
	"elasticsearch": {stream: serveElasticsearch},
	"postgres":      {stream: servePostgres},
	"mongodb":       {stream: serveMongoDB},
	"docker-api":    {stream: serveDockerAPI},
	"mqtt":          {stream: serveMQTT},
	"memcached":     {stream: serveMemcached},
	"sip":           {packet: serveSIP},
	"ipp":           {stream: serveIPP},
	"dicom":         {stream: serveDICOM},
	"hl7":           {stream: serveHL7},
	"adb":           {stream: serveADB},
	"tr069":         {stream: serveTR069},
	"smtp":          {stream: serveSMTP},
	"pop3":          {stream: servePOP3},
	// AI model servers.
	"ollama":     {stream: serveOllama},
	"openai-api": {stream: serveOpenAIAPI},
	"comfyui":    {stream: serveComfyUI},
}

// ProtocolOrder is the order protocols are listed in, as
// contracts.SERVICE_PROTOCOLS has it.
var ProtocolOrder = []string{"smb", "rdp", "ldap", "mssql", "mysql", "redis", "telnet", "ftp", "snmp", "vnc", "git", "kube-api",
	"elasticsearch", "postgres", "mongodb", "docker-api", "mqtt", "memcached", "sip", "ipp", "dicom", "hl7", "adb", "tr069",
	"smtp", "pop3", "ollama", "openai-api", "comfyui"}

// Protocols lists the protocol decoys this agent serves.
func Protocols() []string {
	out := make([]string, 0, len(protocols))
	for _, name := range ProtocolOrder {
		if _, ok := protocols[name]; ok {
			out = append(out, name)
		}
	}
	return out
}

// conv is one protocol conversation: a connection with its byte counts, its
// deadline and its bound on reads.
type conv struct {
	c        net.Conn
	r        *bufio.Reader
	start    time.Time
	in, out  int
	rounds   int
	maxRound int
	research bool
	raw      bool // bytes are counted under a TLS layer (swapRaw)
	local    net.Addr
	uploads  []Upload // files a client wrote (SMB research), sent after the event
	replies  replyState
	p        *Persona // who the decoy says it is; fixed for the connection
	greeted  bool     // the first write has waited its jitter
}

func newConv(c net.Conn, research bool) *conv {
	life, rounds := protoLife, protoRounds
	if research {
		life, rounds = researchLife, researchRound
	}
	start := time.Now()
	c.SetDeadline(start.Add(life))
	return &conv{c: c, r: bufio.NewReaderSize(c, 4096), start: start, maxRound: rounds, research: research,
		local: c.LocalAddr()}
}

func (cv *conv) round() error {
	cv.rounds++
	if cv.rounds > cv.maxRound {
		return errLimit
	}
	return nil
}

func (cv *conv) read(n int) ([]byte, error) {
	if n < 0 || n > protoReadMax {
		return nil, errLimit
	}
	buf := make([]byte, n)
	k, err := io.ReadFull(cv.r, buf)
	if !cv.raw {
		cv.in += k
	}
	return buf[:k], err
}

// line reads up to a line end (LF), at most max bytes, without it.
func (cv *conv) line(max int) (string, error) {
	var out []byte
	for len(out) < max {
		b, err := cv.r.ReadByte()
		if err != nil {
			return string(out), err
		}
		if !cv.raw {
			cv.in++
		}
		if b == '\n' {
			break
		}
		out = append(out, b)
	}
	if len(out) > 0 && out[len(out)-1] == '\r' {
		out = out[:len(out)-1]
	}
	return string(out), nil
}

// persona is who the decoy says it is: its engine's, as the connection
// started.
func (cv *conv) persona() *Persona {
	if cv.p == nil {
		cv.p = fallbackPersona
	}
	return cv.p
}

// fallbackPersona serves a conversation made without an engine (tests).
var fallbackPersona = NewPersona(SeedFrom("fallback"), "", time.Now())

func (cv *conv) write(b []byte) error {
	if !cv.greeted {
		cv.greeted = true
		greetWait()
	}
	n, err := cv.c.Write(b)
	if !cv.raw {
		cv.out += n
	}
	return err
}

// detail is the connection's stream detail. A protocol decoy keeps no excerpt,
// hex or digest of the bytes: a password typed on its own line (Telnet) or
// in a binary field (LDAP, MSSQL) would be in them.
func (cv *conv) detail(f map[string]string, toolFP string) *wire.Detail {
	if cv.replies.generated > 0 {
		if f == nil {
			f = map[string]string{}
		}
		f["generated"] = strconv.Itoa(cv.replies.generated)
	}
	s := &wire.StreamDetail{BytesIn: cv.in, BytesOut: cv.out,
		DurationMS: int(min(max(time.Since(cv.start).Milliseconds(), 0), 3600000)), Facts: f, ToolFP: toolFP}
	if a, ok := cv.local.(*net.TCPAddr); ok {
		s.Local = ipString(a.IP)
	}
	return &wire.Detail{V: detailV2, Stream: s}
}

func ipString(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

func serveProtocol(c net.Conn, h hit, p protocol) {
	cv := newConv(c, h.e.research.Load())
	cv.p = h.e.who()
	d := p.stream(cv, h)
	id := h.emitAt(cv.start, nil, "connect", "accepted", d)
	if sink := h.e.uploads.Load(); sink != nil && len(cv.uploads) > 0 {
		(*sink)(id, cv.uploads)
	}
}

// certMax is how many certificates one agent keeps: more than its listeners
// and identities can ask for, so none is ever made twice in a run (a server
// whose certificate changes between two connections is not one).
const certMax = 1024

var (
	certMu sync.Mutex
	certs  = map[string]tls.Certificate{}
)

// certFor is the certificate kept under key, made by build at first use.
func certFor(key string, build func() (tls.Certificate, error)) (tls.Certificate, error) {
	certMu.Lock()
	defer certMu.Unlock()
	if cert, ok := certs[key]; ok {
		return cert, nil
	}
	cert, err := build()
	if err != nil {
		return cert, err
	}
	if len(certs) >= certMax {
		clear(certs)
	}
	certs[key] = cert
	return cert, nil
}

// serverTLS is the TLS configuration of the decoys that need one (RDP with
// NLA, the Kubernetes API): a self-signed certificate for host, made once per
// host name and run. Its dates are back-dated by a random 1 to 150 days, as a
// certificate in use for a while would be; Windows renews an RDP certificate
// every six months, so it is valid for 180 days.
func serverTLS(host string) (*tls.Config, error) {
	cert, err := certFor("self|"+host, func() (tls.Certificate, error) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
		age, _ := rand.Int(rand.Reader, big.NewInt(150*24))
		from := time.Now().Add(-time.Duration(age.Int64()+24) * time.Hour).Truncate(time.Second)
		template := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: host},
			NotBefore: from, NotAfter: from.Add(180 * 24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames: []string{host}}
		der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
		if err != nil {
			return tls.Certificate{}, err
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
	})
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10}, nil // #nosec G402 -- a decoy answers the old clients intruders use
}

// names are the domain and host a decoy gives itself: its persona's, unless
// its listener's banner names another host ("HOST" or "DOMAIN\HOST").
func names(banner string, p *Persona) (domain, host string) {
	domain, host = p.Domain, p.Host
	for i := 0; i < len(banner); i++ {
		if banner[i] == '\\' {
			if i > 0 {
				domain = banner[:i]
			}
			if i+1 < len(banner) {
				host = banner[i+1:]
			}
			return
		}
	}
	if banner != "" && len(banner) <= 15 {
		host = banner
	}
	return
}

// countingConn counts the bytes under a TLS layer, so a conversation's byte
// counts are of the wire.
type countingConn struct {
	net.Conn
	cv *conv
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.cv.in += n
	return n, err
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.cv.out += n
	return n, err
}

// swapRaw replaces the connection with one that counts its own bytes (a TLS
// connection over a countingConn): reads and writes through it are not
// counted again.
func (cv *conv) swapRaw(c net.Conn) {
	cv.c = &uncounted{c}
	cv.r = bufio.NewReaderSize(&uncounted{c}, 4096)
	cv.raw = true
}

// uncounted marks a connection whose bytes are counted underneath.
type uncounted struct{ net.Conn }

func (cv *conv) writeRaw(b []byte) error {
	_, err := cv.c.Write(b)
	return err
}
