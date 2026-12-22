package wire

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAPrivateAuthorityIsTrustedOnlyWhenNamed(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	ca, err := ReadCA(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := HTTPClient(2*time.Second, nil).Get(srv.URL); err == nil {
		t.Fatal("trusted without the authority")
	}
	client := HTTPClient(2*time.Second, ca)
	res, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	// Updates and uploads use the same trust.
	res, err = NewClient(srv.URL, client).Download().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	os.WriteFile(path, []byte("not a certificate"), 0o600)
	if _, err := ReadCA(path); err == nil {
		t.Fatal("a file with no certificate was taken")
	}
}
