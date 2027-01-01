package wire

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// authority is a certificate authority, and a server with a certificate of its.
func authority(t *testing.T) (*httptest.Server, []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "authority"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{}`) }))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
}

// An authority of the system's that signs for the manager's name is the way in
// between: with ca_only it opens nothing. Downloads go on by any.
func TestOnlyItsOwnAuthorityCounts(t *testing.T) {
	theirs, _ := authority(t)
	ours, own := authority(t)
	sync := func(c *Client) error { _, err := c.Sync(context.Background(), "x", Report{}); return err }
	if err := sync(NewOnlyClient(ours.URL, own)); err != nil {
		t.Errorf("its own manager: %v", err)
	}
	if sync(NewOnlyClient(theirs.URL, own)) == nil {
		t.Error("another authority's certificate passes for the manager's")
	}
	if sync(NewClient(theirs.URL, OnlyClient(Timeout, nil))) == nil {
		t.Error("without an authority everything passes")
	}
	only := NewOnlyClient(ours.URL, own)
	roots := only.Download().Transport.(*http.Transport).TLSClientConfig.RootCAs
	if all, err := x509.SystemCertPool(); err == nil {
		all.AppendCertsFromPEM(own)
		if !roots.Equal(all) {
			t.Error("updates from elsewhere are refused")
		}
	}
	if only.hc.Transport.(*http.Transport).TLSClientConfig.RootCAs.Equal(roots) {
		t.Error("the system's authorities count for the manager")
	}
}
