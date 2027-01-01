package wire

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"
)

// ReadCA reads a PEM file of certificate authorities and checks that it holds
// at least one.
func ReadCA(path string) ([]byte, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator's own file
	if err != nil {
		return nil, fmt.Errorf("certificate authority: %w", err)
	}
	if !x509.NewCertPool().AppendCertsFromPEM(raw) {
		return nil, errors.New("certificate authority: " + path + " holds no PEM certificate")
	}
	return raw, nil
}

// HTTPClient is a client that trusts the system's authorities and those in
// ca (PEM), if any.
func HTTPClient(timeout time.Duration, ca []byte) *http.Client { return httpClient(timeout, ca, false) }

// OnlyClient is a client that trusts the authorities in ca and no other: one
// of the system's that is made to sign for the manager's name, or is added to
// this machine, opens nothing.
func OnlyClient(timeout time.Duration, ca []byte) *http.Client { return httpClient(timeout, ca, true) }

func httpClient(timeout time.Duration, ca []byte, only bool) *http.Client {
	hc := &http.Client{Timeout: timeout}
	if len(ca) == 0 && !only {
		return hc
	}
	roots, err := x509.SystemCertPool()
	if err != nil || only {
		roots = x509.NewCertPool()
	}
	roots.AppendCertsFromPEM(ca)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	hc.Transport = transport
	return hc
}
