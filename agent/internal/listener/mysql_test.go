package listener

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- MySQL's own padding
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// mysqlEngine serves a MySQL decoy that claims banner.
func mysqlEngine(t *testing.T, banner, level string) (string, *recorder) {
	t.Helper()
	m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{},
		Listeners: []wire.Listener{{ID: "decoy", Protocol: "mysql", Port: intPtr(0), Banner: banner}}}
	e, rec := start(t, m, 1, func(e *Engine) { e.SetDetail(true); e.SetCapture(2, level) })
	return e.addr("decoy"), rec
}

const loginCaps = 0x000aa285 | mysqlPluginAuth

func mysqlLoginBody(caps uint32, user, plugin string, scramble []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, caps)
	b = append(b, make([]byte, 28)...)
	b = append(b, user+"\x00"...)
	b = append(append(b, byte(len(scramble))), scramble...)
	return append(b, plugin+"\x00"...)
}

// mysqlSignIn is a client that sends its sign-in and a query without waiting,
// answering a switch of method on the way: enough for a research decoy.
func mysqlSignIn(user, query string) []byte {
	out := mysqlPacket(1, mysqlLoginBody(loginCaps, user, "", nil))
	out = append(out, mysqlPacket(3, []byte{0})...)
	out = append(out, mysqlPacket(0, append([]byte{3}, query...))...)
	return append(out, mysqlPacket(0, []byte{1})...)
}

type mysqlClient struct {
	t *testing.T
	c net.Conn
}

func (c mysqlClient) read() (byte, []byte) {
	c.t.Helper()
	head := make([]byte, 4)
	if _, err := io.ReadFull(c.c, head); err != nil {
		c.t.Fatalf("no packet: %v", err)
	}
	body := make([]byte, int(head[0])|int(head[1])<<8|int(head[2])<<16)
	if _, err := io.ReadFull(c.c, body); err != nil {
		c.t.Fatal(err)
	}
	return head[3], body
}

// greeted reads the handshake: the version, the nonce, the method and
// whether TLS is offered.
func (c mysqlClient) greeted() (version string, nonce []byte, plugin string, secure bool) {
	c.t.Helper()
	_, b := c.read()
	version, rest := cstring(b[1:])
	caps := uint32(binary.LittleEndian.Uint16(rest[13:])) | uint32(binary.LittleEndian.Uint16(rest[18:]))<<16
	nonce = append(append([]byte{}, rest[4:12]...), rest[31:43]...)
	plugin, _ = cstring(rest[44:])
	return version, nonce, plugin, caps&mysqlSSL != 0
}

func sha2Scramble(password string, nonce []byte) []byte {
	one := sha256.Sum256([]byte(password))
	two := sha256.Sum256(one[:])
	mix := sha256.Sum256(append(two[:], nonce...))
	for i := range mix {
		mix[i] ^= one[i]
	}
	return mix[:]
}

// The version decides the method: MySQL 8 offers caching_sha2_password and
// TLS, MariaDB and older MySQL mysql_native_password. The plan's banner names
// the version; one that is no version is not sent.
func TestMySQLOffersWhatItsVersionDoes(t *testing.T) {
	for _, c := range []struct {
		banner, greeting, plugin string
		tls                      bool
	}{
		{"8.4.3", "8.4.3", mysqlSHA2, true},
		{"8.0.39-0ubuntu0.22.04.1", "8.0.39-0ubuntu0.22.04.1", mysqlSHA2, true},
		{"9.1.0", "9.1.0", mysqlSHA2, true},
		{"5.7.44", "5.7.44", mysqlNative, false},
		{"10.11.6-MariaDB-0+deb12u1", "5.5.5-10.11.6-MariaDB-0+deb12u1", mysqlNative, false},
		{"11.4.2-MariaDB", "11.4.2-MariaDB", mysqlNative, false},
	} {
		addr, _ := mysqlEngine(t, c.banner, "standard")
		version, nonce, plugin, secure := mysqlClient{t, dial(t, addr)}.greeted()
		if version != c.greeting || plugin != c.plugin || secure != c.tls || len(nonce) != 20 {
			t.Errorf("%s: greets as %q with %s, tls %v", c.banner, version, plugin, secure)
		}
	}
	addr, _ := mysqlEngine(t, "not a version", "standard")
	if version, _, _, _ := (mysqlClient{t, dial(t, addr)}).greeted(); strings.Contains(version, "not") {
		t.Fatalf("sent the banner %q", version)
	}
}

// A planted password is recognised whatever the client does: the scramble
// goes to the manager in the scheme it can test.
func TestMySQLSendsTheScrambleAndTheClient(t *testing.T) {
	addr, rec := mysqlEngine(t, "8.4.3", "standard")
	c := mysqlClient{t, dial(t, addr)}
	_, nonce, _, _ := c.greeted()
	c.c.Write(mysqlPacket(1, mysqlLoginBody(loginCaps, "app", mysqlSHA2, sha2Scramble("S3cret!", nonce))))
	if seq, b := c.read(); seq != 2 || !bytes.Equal(b, []byte{1, 4}) {
		t.Fatalf("MySQL 8 asks for full authentication: %d % x", seq, b)
	}
	c.c.Close() // As a client does that has neither TLS nor the server's key.
	cred := rec.next(t).Detail.Credential
	if cred.Username != "app" || cred.Challenge == nil || cred.Challenge.Scheme != "mysql-sha2" ||
		cred.Challenge.Challenge != hex.EncodeToString(nonce) ||
		cred.Challenge.Response != hex.EncodeToString(sha2Scramble("S3cret!", nonce)) {
		t.Fatalf("credential %+v", cred)
	}

	// MariaDB: the older method, answered at once.
	addr, rec = mysqlEngine(t, "10.11.6-MariaDB", "standard")
	c = mysqlClient{t, dial(t, addr)}
	_, nonce, _, _ = c.greeted()
	c.c.Write(mysqlPacket(1, mysqlLoginBody(loginCaps, "root", mysqlNative, bytes.Repeat([]byte{7}, 20))))
	if _, b := c.read(); !bytes.Contains(b, []byte("Access denied for user 'root'@'127.0.0.1' (using password: YES)")) {
		t.Fatalf("%q", b)
	}
	cred = rec.next(t).Detail.Credential
	if cred.Challenge == nil || cred.Challenge.Scheme != "mysql-native" || cred.Challenge.Challenge != hex.EncodeToString(nonce) {
		t.Fatalf("credential %+v", cred)
	}
}

// A client that starts with the old method is switched to the one offered,
// with a nonce of its own.
func TestMySQLSwitchesTheMethod(t *testing.T) {
	addr, rec := mysqlEngine(t, "8.4.3", "standard")
	c := mysqlClient{t, dial(t, addr)}
	_, first, _, _ := c.greeted()
	c.c.Write(mysqlPacket(1, mysqlLoginBody(loginCaps, "app", mysqlNative, bytes.Repeat([]byte{7}, 20))))
	_, b := c.read()
	plugin, rest := cstring(b[1:])
	if b[0] != 0xfe || plugin != mysqlSHA2 || len(rest) != 21 || bytes.Equal(rest[:20], first) {
		t.Fatalf("% x", b)
	}
	c.c.Write(mysqlPacket(3, sha2Scramble("S3cret!", rest[:20])))
	c.read()
	c.c.Close()
	cred := rec.next(t).Detail.Credential
	if cred.Challenge == nil || cred.Challenge.Scheme != "mysql-sha2" || cred.Challenge.Challenge != hex.EncodeToString(rest[:20]) {
		t.Fatalf("credential %+v", cred.Challenge)
	}
}

// Full authentication: the password comes in clear over TLS, or encrypted
// with the server's key; its digest is kept, and with research capture the
// password itself.
func TestMySQLFullAuthentication(t *testing.T) {
	addr, rec := mysqlEngine(t, "8.4.3", "research")
	raw := dial(t, addr)
	c := mysqlClient{t, raw}
	_, nonce, _, _ := c.greeted()
	request := mysqlLoginBody(loginCaps|mysqlSSL, "", "", nil)[:32]
	raw.Write(mysqlPacket(1, request))
	secure := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- our own decoy
	if err := secure.Handshake(); err != nil {
		t.Fatal(err)
	}
	cert := secure.ConnectionState().PeerCertificates[0]
	if cert.Subject.CommonName != "MySQL_Server_8.4.3_Auto_Generated_Server_Certificate" ||
		cert.Issuer.CommonName != "MySQL_Server_8.4.3_Auto_Generated_CA_Certificate" || cert.PublicKeyAlgorithm != x509.RSA {
		t.Fatalf("certificate %v issued by %v", cert.Subject, cert.Issuer)
	}
	c.c = secure
	secure.Write(mysqlPacket(2, mysqlLoginBody(loginCaps|mysqlSSL, "app", mysqlSHA2, sha2Scramble("S3cret!", nonce))))
	c.read()
	secure.Write(mysqlPacket(4, []byte("S3cret!\x00")))
	if seq, b := c.read(); seq != 5 || b[0] != 0 {
		t.Fatalf("a research decoy lets it in: %d % x", seq, b)
	}
	secure.Close()
	ev := rec.next(t)
	if p := ev.Detail.Credential.Password; p == nil || *p != "S3cret!" || !strings.HasPrefix(ev.Detail.Stream.Facts["tls"], "TLS 1.") {
		t.Fatalf("%+v %v", ev.Detail.Credential, ev.Detail.Stream.Facts)
	}

	addr, rec = mysqlEngine(t, "8.4.3", "standard")
	c = mysqlClient{t, dial(t, addr)}
	_, nonce, _, _ = c.greeted()
	c.c.Write(mysqlPacket(1, mysqlLoginBody(loginCaps, "app", mysqlSHA2, sha2Scramble("S3cret!", nonce))))
	c.read()
	c.c.Write(mysqlPacket(3, []byte{2}))
	_, b := c.read()
	block, _ := pem.Decode(b[1:])
	if block == nil {
		t.Fatalf("no key: %q", b)
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("S3cret!\x00")
	for i := range secret {
		secret[i] ^= nonce[i]
	}
	sealed, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, key.(*rsa.PublicKey), secret, nil) // #nosec G401
	if err != nil {
		t.Fatal(err)
	}
	c.c.Write(mysqlPacket(5, sealed))
	if seq, b := c.read(); seq != 6 || !bytes.Contains(b, []byte("Access denied")) {
		t.Fatalf("%d %q", seq, b)
	}
	cred := rec.next(t).Detail.Credential
	if cred.Password != nil || cred.PasswordLength == nil || *cred.PasswordLength != 7 {
		t.Fatalf("a standard sensor sends the length and digest, not the password: %+v", cred)
	}
}

// The MySQL client itself, where it is installed (every Ubuntu runner has
// it): it signs in with the current method and with the old one, and reads
// rows, which it could not while every result ended as MySQL 5.7's do.
func TestRealMySQLClient(t *testing.T) {
	client, err := exec.LookPath("mysql")
	if err != nil {
		t.Skip("no mysql client")
	}
	run := func(addr string, args ...string) string {
		host, port, _ := net.SplitHostPort(addr)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, _ := exec.CommandContext(ctx, client, append([]string{"--no-defaults", "-h", host, "-P", port, "-uapp", "-pS3cret!"}, args...)...).CombinedOutput()
		return string(out)
	}
	for _, banner := range []string{"8.4.3", "10.11.6-MariaDB-0+deb12u1"} {
		addr, rec := mysqlEngine(t, banner, "standard")
		if out := run(addr, "-e", "select 1"); !strings.Contains(out, "ERROR 1045 (28000): Access denied for user 'app'@'127.0.0.1' (using password: YES)") {
			t.Fatalf("%s: %s", banner, out)
		}
		if c := rec.next(t).Detail.Credential; c.Username != "app" || c.Challenge == nil {
			t.Fatalf("%s: %+v", banner, c)
		}
		addr, rec = mysqlEngine(t, banner, "research")
		out := run(addr, "-D", "shop", "-e", "select version(); select user(); select database(); show databases")
		for _, want := range []string{banner, "app@127.0.0.1", "shop", "performance_schema"} {
			if !strings.Contains(out, want) {
				t.Fatalf("%s: no %q in %s", banner, want, out)
			}
		}
		ev := rec.next(t)
		if n := len(ev.Detail.Session.Commands); n < 4 {
			t.Fatalf("%s: %d commands", banner, n)
		}
		if banner == "8.4.3" && (ev.Detail.Credential.Password == nil || *ev.Detail.Credential.Password != "S3cret!") {
			t.Fatalf("%s: %+v", banner, ev.Detail.Credential)
		}
	}
}
