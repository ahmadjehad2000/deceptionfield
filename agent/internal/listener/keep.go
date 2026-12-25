package listener

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"
)

// The decoys' own keys and certificates. A server keeps its key: one whose
// certificate or host key is new after every restart, or that two servers
// share, is no server. So each is made once, for one use by one persona, and
// kept in the agent's state folder.

// keepMax bounds what is kept, in memory and on disk.
const keepMax = 1024

type kept struct {
	mu    sync.Mutex // held while it is made, so others wait for that one only
	chain [][]byte   // certificates, DER; none for a bare key
	key   crypto.Signer
	until time.Time // when the certificate ends; zero for a bare key
}

var keeper struct {
	mu    sync.Mutex
	dir   string // the folder, when files is one
	files Files  // nil keeps them in memory only
	kept  map[string]*kept
}

// KeepKeys says where the decoys' keys are kept ("" keeps them in memory
// only). A folder grown past keepMax files loses its oldest.
func KeepKeys(dir string) {
	keeper.mu.Lock()
	defer keeper.mu.Unlock()
	keeper.dir, keeper.files, keeper.kept = dir, nil, nil
	if dir == "" {
		return
	}
	keeper.files = Folder(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Printf("listener: keys are not kept: %v", err)
		keeper.dir, keeper.files = "", nil
		return
	}
	entries, _ := os.ReadDir(dir)
	entries = slices.DeleteFunc(entries, os.DirEntry.IsDir) // An owner's own certificates (https.go).
	if len(entries) <= keepMax {
		return
	}
	at := func(e os.DirEntry) time.Time {
		if info, err := e.Info(); err == nil {
			return info.ModTime()
		}
		return time.Time{}
	}
	sort.Slice(entries, func(i, j int) bool { return at(entries[i]).Before(at(entries[j])) })
	for _, e := range entries[:len(entries)-keepMax] {
		os.Remove(filepath.Join(dir, e.Name()))
	}
}

// KeepKeysIn says who keeps them.
func KeepKeysIn(files Files) {
	keeper.mu.Lock()
	defer keeper.mu.Unlock()
	keeper.dir, keeper.files, keeper.kept = "", files, nil
}

// keep returns what is kept under name, made by build the first time and
// again once its certificate has ended.
func keep(name string, build func() (chain [][]byte, key crypto.Signer, err error)) (*kept, error) {
	keeper.mu.Lock()
	if keeper.kept == nil || len(keeper.kept) >= keepMax {
		keeper.kept = map[string]*kept{}
	}
	k := keeper.kept[name]
	if k == nil {
		k = &kept{}
		keeper.kept[name] = k
	}
	files := keeper.files
	keeper.mu.Unlock()

	k.mu.Lock()
	defer k.mu.Unlock()
	if k.valid() {
		return k, nil
	}
	file := ""
	if files != nil {
		sum := sha256.Sum256([]byte(name))
		file = hex.EncodeToString(sum[:12]) + ".pem"
		if raw, _, err := files.Read(file); err == nil && k.read(raw) && k.valid() {
			return k, nil
		}
	}
	chain, key, err := build()
	if err != nil {
		return nil, err
	}
	k.set(chain, key)
	if file != "" {
		if err := k.write(files, file); err != nil {
			log.Printf("listener: a key was not kept: %v", err)
		}
	}
	return k, nil
}

func (k *kept) valid() bool {
	return k.key != nil && (k.until.IsZero() || time.Now().Before(k.until))
}

func (k *kept) set(chain [][]byte, key crypto.Signer) {
	k.chain, k.key, k.until = chain, key, time.Time{}
	if len(chain) > 0 {
		if leaf, err := x509.ParseCertificate(chain[0]); err == nil {
			k.until = leaf.NotAfter
		}
	}
}

func (k *kept) read(raw []byte) bool {
	var chain [][]byte
	var key crypto.Signer
	for {
		var block *pem.Block
		if block, raw = pem.Decode(raw); block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE":
			chain = append(chain, block.Bytes)
		case "PRIVATE KEY":
			parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return false
			}
			key, _ = parsed.(crypto.Signer)
		}
	}
	if key == nil {
		return false
	}
	k.set(chain, key)
	return true
}

func (k *kept) write(files Files, name string) error {
	der, err := x509.MarshalPKCS8PrivateKey(k.key)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	pem.Encode(&b, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	for _, c := range k.chain {
		pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c})
	}
	return files.Write(name, b.Bytes())
}

// certOf is a kept certificate as TLS takes it.
func certOf(k *kept) tls.Certificate {
	return tls.Certificate{Certificate: k.chain, PrivateKey: k.key}
}

// owner names what is one persona's own, so no two share it.
func (p *Persona) owner(use string) string { return use + "|" + strconv.FormatUint(p.Seed, 16) }

// serverTLS is the TLS configuration of the decoys that need one (RDP with
// NLA, the Kubernetes API): the persona's self-signed certificate for host.
// Its dates are back-dated by a random 1 to 150 days, as a certificate in use
// for a while would be; Windows renews an RDP certificate every six months, so
// it is valid for 180 days, and then replaced.
func serverTLS(host string, p *Persona) (*tls.Config, error) {
	k, err := selfSigned("self|"+host, host, 180, p)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{certOf(k)}, MinVersion: tls.VersionTLS10}, nil // #nosec G402 -- a decoy answers the old clients intruders use
}

// selfSigned is the persona's own certificate for host, kept under use and
// made to last that many days.
func selfSigned(use, host string, days int, p *Persona) (*kept, error) {
	return keep(p.owner(use), func() ([][]byte, crypto.Signer, error) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
		age, _ := rand.Int(rand.Reader, big.NewInt(150*24))
		from := time.Now().Add(-time.Duration(age.Int64()+24) * time.Hour).Truncate(time.Second)
		template := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: host},
			NotBefore: from, NotAfter: from.Add(time.Duration(days) * 24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames: []string{host}}
		der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
		return [][]byte{der}, key, err
	})
}
