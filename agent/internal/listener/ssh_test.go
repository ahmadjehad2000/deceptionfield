package listener

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

func quickSSH(t *testing.T) {
	t.Helper()
	old := sshFailWait
	sshFailWait = [2]time.Duration{}
	t.Cleanup(func() { sshFailWait = old })
}

// openssh runs the real client against addr with one password for every
// prompt, and returns what it said.
func openssh(t *testing.T, addr, user, password string, options ...string) string {
	t.Helper()
	dir := t.TempDir()
	ask := filepath.Join(dir, "ask")
	if err := os.WriteFile(ask, []byte("#!/bin/sh\nprintf '%s\\n' \"$DF_ANSWER\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(addr)
	args := []string{"-v", "-F", "none", "-p", port, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + filepath.Join(dir, "known"),
		"-o", "ConnectTimeout=10", "-o", "IdentityAgent=none"}
	args = append(append(args, options...), user+"@"+host, "true")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", args...)
	cmd.Env = append(os.Environ(), "DF_ANSWER="+password, "SSH_ASKPASS="+ask, "SSH_ASKPASS_REQUIRE=force", "DISPLAY=:0", "HOME="+dir)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("the decoy let someone in:\n%s", out)
	}
	return string(out)
}

func needSSH(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ssh"); err != nil || runtime.GOOS == "windows" {
		t.Skip("no OpenSSH client here")
	}
}

// The real client, over every algorithm the decoy offers: it gets as far as a
// refused password, so each is spoken right, and it accepts the host key.
func TestOpenSSHSpeaksToTheDecoy(t *testing.T) {
	needSSH(t)
	quickSSH(t)
	p := NewPersona(1, "", time.Now())
	for seed := uint64(2); p.OSID == "rocky"; seed++ { // It offers fewer ciphers.
		p = NewPersona(seed, "", time.Now())
	}
	e, rec := start(t, &wire.Manifest{SchemaVersion: 1, Listeners: []wire.Listener{{ID: "decoy", Protocol: "ssh", Port: intPtr(0)}}}, 1,
		func(e *Engine) { e.SetDetail(true); e.SetCapture(2, "research"); e.SetPersona(p) })
	addr, o := e.addr("decoy"), sshOfferOf(p)
	var cases [][]string
	for _, k := range o.kex[:len(o.kex)-1] {
		cases = append(cases, []string{"-o", "KexAlgorithms=" + k})
	}
	for _, k := range o.hostKeys {
		cases = append(cases, []string{"-o", "HostKeyAlgorithms=" + k})
	}
	for _, c := range o.ciphers {
		if strings.Contains(c, "gcm") {
			cases = append(cases, []string{"-o", "Ciphers=" + c})
			continue
		}
		for _, m := range o.macs {
			cases = append(cases, []string{"-o", "Ciphers=" + c, "-o", "MACs=" + m})
		}
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for _, options := range cases {
		wg.Add(1)
		go func(options []string) {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			out := openssh(t, addr, "deploy", "Winter2026!", append(options, "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1")...)
			if !strings.Contains(out, "Permission denied (publickey") {
				t.Errorf("%v:\n%s", options, out)
			}
		}(options)
	}
	wg.Wait()
	for range cases {
		d := rec.next(t).Detail
		if d.Credential == nil || d.Credential.Method != "ssh" || d.Credential.Username != "deploy" || d.Credential.Password == nil || *d.Credential.Password != "Winter2026!" {
			t.Fatalf("%+v", d.Credential)
		}
		if d.Session != nil {
			t.Fatal("a session behind a refused sign-in")
		}
	}
}

// Every password tried is an event, sshd's six end the connection, and the
// client's version and HASSH come along.
func TestEveryPasswordTriedOverSSHIsRecorded(t *testing.T) {
	needSSH(t)
	quickSSH(t)
	addr, rec := protoEngine(t, "ssh", "standard")
	out := openssh(t, addr, "root", "toor", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=9")
	if !strings.Contains(out, "Too many authentication failures") {
		t.Fatalf("%s", out)
	}
	for i := 1; i <= sshTries; i++ {
		d := rec.next(t).Detail
		c, f := d.Credential, d.Stream.Facts
		if c == nil || c.Username != "root" || c.PasswordDigest == nil || c.Password != nil {
			t.Fatalf("try %d: %+v", i, c)
		}
		if f["tries"] != string(rune('0'+i)) || !strings.HasPrefix(f["client"], "SSH-2.0-OpenSSH_") || len(f["hassh"]) != 32 {
			t.Fatalf("try %d: %v", i, f)
		}
		if d.Stream.ToolFP != fingerprint("ssh", f["hassh"]) || d.Stream.Local != "127.0.0.1" {
			t.Fatalf("%+v", d.Stream)
		}
	}
	if time.Sleep(100 * time.Millisecond); rec.count() != sshTries {
		t.Fatalf("%d events for %d passwords", rec.count(), sshTries)
	}
}

// A key is refused like a wrong one, and its fingerprint is kept: a key stolen
// from a host is as good a lead as a password.
func TestAnOfferedKeyIsNamed(t *testing.T) {
	needSSH(t)
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	quickSSH(t)
	addr, rec := protoEngine(t, "ssh", "standard")
	key := filepath.Join(t.TempDir(), "id")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
	openssh(t, addr, "git", "", "-i", key, "-o", "IdentitiesOnly=yes", "-o", "PasswordAuthentication=no")
	d := rec.next(t).Detail
	pub, _ := os.ReadFile(key + ".pub")
	blob, _ := base64.StdEncoding.DecodeString(strings.Fields(string(pub))[1])
	sum := sha256.Sum256(blob)
	if want := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]); d.Stream.Facts["keys"] != want {
		t.Fatalf("%v, want %s", d.Stream.Facts, want)
	}
	if d.Credential == nil || d.Credential.Username != "git" || d.Credential.PasswordDigest != nil {
		t.Fatalf("%+v", d.Credential)
	}
}

func TestTheHostKeyStaysAndIsThePersonasOwn(t *testing.T) {
	KeepKeys(t.TempDir())
	t.Cleanup(func() { KeepKeys("") })
	a, b := NewPersona(1, "", time.Now()), NewPersona(2, "", time.Now())
	for _, algorithm := range []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-256", "rsa-sha2-512"} {
		_, first, err := sshHostKey(algorithm, a)
		if err != nil {
			t.Fatal(err)
		}
		dir := keeper.dir
		KeepKeys(dir) // A restart.
		_, again, _ := sshHostKey(algorithm, a)
		_, other, _ := sshHostKey(algorithm, b)
		if string(first) != string(again) || string(first) == string(other) {
			t.Fatalf("%s: a new key after a restart, or one shared", algorithm)
		}
	}
}

// What is no SSH client is answered as sshd answers it, and recorded.
func TestSSHAnswersOtherClientsAsSSHDDoes(t *testing.T) {
	addr, rec := protoEngine(t, "ssh", "standard")
	for input, want := range map[string]string{
		"GET / HTTP/1.1\r\nHost: x\r\n\r\n": "Invalid SSH identification string.\r\n",
		"SSH-1.5-old\r\n":                   "Protocol major versions differ.\r\n",
	} {
		got := probeOnce(addr, input, false)
		if !strings.HasPrefix(got, "SSH-2.0-OpenSSH_") || !strings.HasSuffix(got, want) {
			t.Errorf("%q answered %q", input, got)
		}
		rec.next(t)
	}
	if got := sshVersion("SSH-2.0-OpenSSH_7.4\r\n", NewPersona(1, "", time.Now())); got != "SSH-2.0-OpenSSH_7.4" {
		t.Errorf("a banner of its own: %q", got)
	}
}

func TestSSHPicksByTheClientsOrder(t *testing.T) {
	p := NewPersona(1, "", time.Now())
	o := sshOfferOf(p)
	client := o
	client.kex = []string{"sntrup761x25519-sha512@openssh.com", "ecdh-sha2-nistp521", "curve25519-sha256", "ext-info-c", sshStrictClient}
	c, ok := sshAgree(sshInit(client), o)
	if !ok || c.kex != "ecdh-sha2-nistp521" || !c.strict || !c.extInfo || c.skip {
		t.Fatalf("%+v %v", c, ok)
	}
	client.kex = []string{"diffie-hellman-group1-sha1"}
	if _, ok := sshAgree(sshInit(client), o); ok {
		t.Fatal("agreed on what it does not have")
	}
	// The marks of strict mode are no algorithms.
	client.kex = []string{sshStrictServer}
	if _, ok := sshAgree(sshInit(client), o); ok {
		t.Fatal("picked a mark")
	}
	for _, bad := range [][]byte{nil, {sshKexInit}, sshInit(o)[:40]} {
		if _, ok := sshAgree(bad, o); ok {
			t.Fatalf("%x", bad)
		}
	}
}

// Whatever comes after the first line, the decoy ends without a panic, never
// says a sign-in worked, and always leaves an event.
func FuzzSSH(f *testing.F) {
	o := sshOfferOf(NewPersona(1, "", time.Now()))
	// The quick algorithms: an RSA key takes a fuzzing build minutes to make.
	o.kex, o.hostKeys = []string{"curve25519-sha256"}, []string{"ssh-ed25519"}
	packet := func(payload []byte) []byte {
		s := &sshConn{cv: newConv(discard{}, false)}
		s.cv.greeted = true
		var got capture
		s.cv.c = &got
		s.send(payload)
		return got.b
	}
	f.Add(packet(sshInit(o)))
	f.Add(append(packet(sshInit(o)), packet(sshString([]byte{sshKexDHInit}, make([]byte, 32)))...))
	f.Add([]byte{0, 0, 0, 12, 4, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte("SSH-2.0-x\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		a, b := net.Pipe()
		go func() {
			b.Write([]byte("SSH-2.0-fuzz\r\n"))
			b.Write(data)
			b.Close()
		}()
		go func() {
			buf := make([]byte, 4096)
			for {
				if _, err := b.Read(buf); err != nil {
					return
				}
			}
		}()
		cv := newConv(a, true)
		cv.greeted = true
		d := serveSSH(cv, hit{e: New("127.0.0.1", func(wire.Event) {}), p: &plan{}})
		a.Close()
		if d == nil || d.Stream == nil || d.Session != nil {
			t.Fatalf("%+v", d)
		}
	})
}

type discard struct{ net.Conn }

func (discard) SetDeadline(time.Time) error { return nil }
func (discard) LocalAddr() net.Addr         { return &net.TCPAddr{} }

type capture struct {
	discard
	b []byte
}

func (c *capture) Write(b []byte) (int, error) { c.b = append(c.b, b...); return len(b), nil }
