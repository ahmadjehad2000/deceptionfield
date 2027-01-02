package listener

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

func httpsManifest(tarpit bool) *wire.Manifest {
	return &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{"a1": "secret body\n"},
		Listeners: []wire.Listener{{ID: "web", Protocol: HTTPSProtocol, Port: intPtr(0), Tarpit: tarpit},
			{ID: "plain", Protocol: "http", Port: intPtr(0)}},
		Placements: []wire.Placement{{ID: "p1", Listener: "web", Asset: "a1", Path: "/reports/q3.txt"},
			{ID: "p2", Listener: "plain", Asset: "a1", Path: "/reports/q3.txt"}}}
}

// over makes one request inside TLS and returns the certificate it met.
func over(t *testing.T, addr, raw string, max uint16) (string, *x509.Certificate) {
	t.Helper()
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: max, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, raw)
	out, err := io.ReadAll(c)
	if err != nil {
		t.Errorf("the server hung up without a goodbye: %v", err)
	}
	return string(out), c.ConnectionState().PeerCertificates[0]
}

const request = "GET /reports/q3.txt HTTP/1.1\r\nHost: x\r\nUser-Agent: curl/8\r\n\r\n"

func TestAnHTTPSDecoyIsTheWebDecoyBehindACertificateItKeeps(t *testing.T) {
	dir := t.TempDir()
	KeepKeys(dir)
	t.Cleanup(func() { KeepKeys("") })
	e, rec := start(t, httpsManifest(false), 7)
	e.SetDetail(true)
	answer, first := over(t, e.addr("web"), request, 0)
	if dated(answer) != asServer(e, "200 OK", "", "secret body\n", false) || dated(answer) != dated(exchange(t, e.addr("plain"), request)) {
		t.Fatalf("answered %q", answer)
	}
	ev := rec.next(t)
	if ev.Listener != "web" || ev.Action != "GET" || ev.Outcome != "served" || *ev.Placement != "p1" || ev.Detail.HTTP.Headers["user-agent"] != "curl/8" {
		t.Fatalf("%+v", ev)
	}
	rec.next(t) // The plain one's.
	p := e.who()
	host := p.Linux
	if p.TTL == 128 {
		host = p.Host
	}
	if want := strings.ToLower(host + "." + p.Domain + ".local"); first.Subject.CommonName != want || first.VerifyHostname(want) != nil {
		t.Errorf("the certificate names %q, the server is %q", first.Subject.CommonName, want)
	}
	if age := time.Since(first.NotBefore); age < 24*time.Hour || first.NotAfter.Sub(first.NotBefore) != 730*24*time.Hour {
		t.Errorf("made for this moment: %v to %v", first.NotBefore, first.NotAfter)
	}
	KeepKeys(dir) // As after a restart.
	if _, again := over(t, e.addr("web"), request, tls.VersionTLS12); !again.Equal(first) {
		t.Error("another certificate after a restart")
	}
	rec.next(t)
	// Neither a request without TLS nor a handshake that nothing follows is a hit, or takes the decoy down.
	exchange(t, e.addr("web"), request)
	if c, err := tls.Dial("tcp", e.addr("web"), &tls.Config{InsecureSkipVerify: true}); err != nil {
		t.Fatal(err)
	} else {
		c.Close()
	}
	over(t, e.addr("web"), "GET /missing HTTP/1.1\r\nHost: x\r\n\r\n", 0)
	if ev := rec.next(t); ev.Outcome != "missing" {
		t.Errorf("%+v", ev)
	}
}

func TestAnHTTPSTarpitHoldsInsideTLS(t *testing.T) {
	old := tarpitTick
	tarpitTick = 20 * time.Millisecond
	t.Cleanup(func() { tarpitTick = old })
	e, rec := start(t, httpsManifest(true), 1)
	c, err := tls.Dial("tcp", e.addr("web"), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, request)
	rec.next(t)
	c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	out, _ := io.ReadAll(c)
	if !strings.HasPrefix(string(out), "HTTP/1.1 200 OK\r\n") || strings.Contains(string(out), "\r\n\r\n") || strings.Count(string(out), "\r\n") < 5 {
		t.Fatalf("%q", out)
	}
}

// pair writes an owner's certificate for name, valid from and for that long.
func pair(t *testing.T, dir, id, name string, from time.Time, days int) {
	t.Helper()
	if from.IsZero() {
		from = time.Now().Add(-time.Hour)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{SerialNumber: big.NewInt(from.Unix()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: from, NotAfter: from.Add(time.Duration(days) * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	k := &kept{chain: [][]byte{der}, key: key}
	path := filepath.Join(dir, "whole.pem")
	if err := k.write(Folder(dir), "whole.pem"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	at := bytes.Index(raw, []byte("-----BEGIN CERTIFICATE"))
	os.MkdirAll(filepath.Join(dir, ownFolder), 0o700)
	os.WriteFile(filepath.Join(dir, ownFolder, id+".key"), raw[:at], 0o600)
	os.WriteFile(filepath.Join(dir, ownFolder, id+".crt"), raw[at:], 0o600)
	os.Remove(path)
}

func TestAnOwnersCertificateIsUsedReadAgainAndNeverTakesTheDecoyDown(t *testing.T) {
	dir := t.TempDir()
	KeepKeys(dir)
	old := ownEvery
	ownEvery = 0
	t.Cleanup(func() { KeepKeys(""); ownEvery = old })
	m := httpsManifest(false)
	e, _ := start(t, m, 1)
	met := func() string {
		t.Helper()
		_, cert := over(t, e.addr("web"), request, 0)
		return cert.Subject.CommonName
	}
	reason := func() string {
		t.Helper()
		st := e.Reconcile(m, 1)["web"]
		if !st.Ready || len(st.Reason) > 80 {
			t.Fatalf("%+v", st)
		}
		return st.Reason
	}
	made := met()
	if reason() != "" {
		t.Fatal("a problem without a file")
	}
	pair(t, dir, "web", "www.example.com", time.Time{}, 90)
	if met() != "www.example.com" || reason() != "" {
		t.Fatalf("met %s: %s", met(), reason())
	}
	pair(t, dir, "web", "new.example.com", time.Time{}, 90) // Renewed while it runs.
	if met() != "new.example.com" {
		t.Fatal("the old certificate serves on")
	}
	crt := filepath.Join(dir, ownFolder, "web.crt")
	os.WriteFile(crt, []byte("half"), 0o600)
	if met() != "new.example.com" { // The first look: perhaps it is being replaced.
		t.Fatal("dropped in the middle of a renewal")
	}
	if met() != made || reason() != ownUnusable {
		t.Fatalf("broken files: met %s: %s", met(), reason())
	}
	os.Remove(crt)
	if met() != made || reason() != ownMissing {
		t.Fatalf("one file: met %s: %s", met(), reason())
	}
	pair(t, dir, "web", "old.example.com", time.Now().Add(-100*24*time.Hour), 90)
	if met() != made || reason() != ownExpired {
		t.Fatalf("expired: met %s: %s", met(), reason())
	}
	pair(t, dir, "web", "soon.example.com", time.Now().Add(24*time.Hour), 90)
	if met() != made || reason() != ownEarly {
		t.Fatalf("early: met %s: %s", met(), reason())
	}
	os.RemoveAll(filepath.Join(dir, ownFolder))
	if met() != made || reason() != "" {
		t.Fatal("still a problem after the files are gone")
	}
	pair(t, dir, "plain", "other.example.com", time.Time{}, 90) // Another decoy's.
	if met() != made {
		t.Fatal("another decoy's certificate")
	}
}
