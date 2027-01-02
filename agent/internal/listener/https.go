package listener

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io/fs"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// HTTPSProtocol is the web decoy over TLS: the pages, answers and evidence of
// `http`, behind a certificate. The agent makes that certificate itself, one
// for each persona, unless the decoy has its own (ownCertificate).
const HTTPSProtocol = "https"

func isWeb(protocol string) bool { return protocol == "http" || protocol == HTTPSProtocol }

// serveHTTPS is serveHTTP inside TLS. Like a request that never comes, a
// handshake that fails or that nothing follows is no hit.
func serveHTTPS(c net.Conn, h hit) {
	config, err := webTLS(h.p.listener.ID, h.persona())
	if err != nil {
		return
	}
	c.SetDeadline(time.Now().Add(h.e.headTimeout))
	h.greet = &tlsSigns{}
	server := tls.Server(c, hears(config, h.greet))
	if err := server.Handshake(); err != nil {
		if spokeHTTP(err) {
			c.SetWriteDeadline(time.Now().Add(writeTimeout))
			c.Write([]byte(h.webServerOf(c, "").plainOnTLS()))
		}
		return
	}
	serveHTTP(server, h)
	c.SetDeadline(time.Now().Add(writeTimeout))
	server.Close() // Says goodbye, as a server does.
}

// spokeHTTP says whether a handshake failed because the client sent plain HTTP:
// what a TLS server reads as the head of its first record then are letters.
func spokeHTTP(err error) bool {
	var wrong tls.RecordHeaderError
	if !errors.As(err, &wrong) {
		return false
	}
	switch string(wrong.RecordHeader[:]) {
	case "GET /", "HEAD ", "POST ", "PUT /", "OPTIO":
		return true
	}
	return false
}

// webTLS speaks what a web server of today does.
func webTLS(id string, p *Persona) (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	if cert, _ := ownCertificate(id); cert != nil {
		config.Certificates = []tls.Certificate{*cert}
		return config, nil
	}
	host := p.Linux
	if p.TTL == 128 { // A Windows server: IIS.
		host = p.Host
	}
	name := strings.ToLower(host + "." + p.Domain + ".local")
	k, err := selfSigned("web|"+name, name, 730, p)
	if err != nil {
		return nil, err
	}
	config.Certificates = []tls.Certificate{certOf(k)}
	return config, nil
}

// An owner's own certificate for one decoy: own/LISTENER.crt (the certificate,
// then the chain) and own/LISTENER.key in the folder of the decoys' keys, both
// PEM. Files, because a private key has no business passing through the
// manager; read again when they change, so that certbot can renew them.
const ownFolder = "own"

var ownEvery = 10 * time.Second // How often the files are looked at.

// What the manager is told, at most 80 characters (health.py shows it).
const (
	OwnProblem  = "Own certificate: "
	ownMissing  = OwnProblem + "one of its two files is missing"
	ownUnusable = OwnProblem + "the files do not fit together or cannot be read"
	ownExpired  = OwnProblem + "it has expired"
	ownEarly    = OwnProblem + "it is not valid yet"
)

type ownCert struct {
	looked  time.Time
	stamp   string
	cert    *tls.Certificate
	leaf    *x509.Certificate
	problem string
}

var owns struct {
	mu    sync.Mutex
	files Files
	certs map[string]*ownCert
}

// ownCertificate is the decoy's own certificate, or nil and what is wrong with
// it: "" when there is none.
func ownCertificate(id string) (*tls.Certificate, string) {
	keeper.mu.Lock()
	files := keeper.files
	keeper.mu.Unlock()
	owns.mu.Lock()
	defer owns.mu.Unlock()
	if owns.certs == nil || owns.files != files {
		owns.files, owns.certs = files, map[string]*ownCert{}
	}
	if files == nil || id != filepath.Base(id) {
		return nil, ""
	}
	o := owns.certs[id]
	if o == nil {
		o = &ownCert{}
		owns.certs[id] = o
	}
	now := time.Now()
	if now.Sub(o.looked) >= ownEvery || o.looked.IsZero() {
		o.looked = now
		o.look(files, ownFolder+"/"+id)
	}
	switch {
	case o.cert == nil:
		return nil, o.problem
	case now.After(o.leaf.NotAfter):
		return nil, ownExpired
	case now.Before(o.leaf.NotBefore):
		return nil, ownEarly
	}
	return o.cert, ""
}

// look reads the pair again when either file has changed. A pair that is being
// replaced may not fit for a moment: what served before serves on until the
// next look, which finds both new.
func (o *ownCert) look(files Files, name string) {
	crt, crtStamp, crtErr := files.Read(name + ".crt")
	key, keyStamp, keyErr := files.Read(name + ".key")
	if errors.Is(crtErr, fs.ErrNotExist) && errors.Is(keyErr, fs.ErrNotExist) {
		*o = ownCert{looked: o.looked}
		return
	}
	if errors.Is(crtErr, fs.ErrNotExist) || errors.Is(keyErr, fs.ErrNotExist) {
		o.fail(ownMissing, "")
		return
	}
	stamp := crtStamp + "|" + keyStamp
	if crtErr != nil || keyErr != nil {
		o.fail(ownUnusable, stamp)
		return
	}
	if stamp == o.stamp && o.problem == "" {
		return
	}
	pair, err := tls.X509KeyPair(crt, key)
	if err != nil {
		o.fail(ownUnusable, stamp)
		return
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		o.fail(ownUnusable, stamp)
		return
	}
	o.stamp, o.cert, o.leaf, o.problem = stamp, &pair, leaf, ""
}

func (o *ownCert) fail(problem, stamp string) {
	if o.cert != nil && o.problem == "" {
		o.problem = problem // The first look at it: perhaps half replaced.
		return
	}
	o.stamp, o.cert, o.leaf, o.problem = stamp, nil, nil, problem
}
