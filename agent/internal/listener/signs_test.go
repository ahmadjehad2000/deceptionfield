package listener

import (
	"crypto/tls"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

func hello(ciphers, extensions []uint16) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{CipherSuites: ciphers, Extensions: extensions, SupportedVersions: []uint16{0x0304, 0x0303}, SupportedProtos: []string{"h2"}}
}

func TestAGreetingIsReadWithoutWhatIsMadeUp(t *testing.T) {
	chrome := readHello(hello([]uint16{0x1a1a, 0x1301, 0x1302}, []uint16{0x2a2a, 0, 43, 10}))
	again := readHello(hello([]uint16{0xcaca, 0x1301, 0x1302}, []uint16{10, 0, 0x4a4a, 43})) // Others made up, in another order.
	plain := readHello(hello([]uint16{0x1301, 0x1302}, []uint16{0, 43, 10}))
	other := readHello(hello([]uint16{0x1302, 0x1301}, []uint16{0, 43, 10}))
	if !chrome.grease || chrome != again || plain.grease || plain.fp != chrome.fp || other.fp == plain.fp {
		t.Fatalf("%+v %+v %+v %+v", chrome, again, plain, other)
	}
	for v, want := range map[uint16]bool{0x0a0a: true, 0xfafa: true, 0x0a1a: false, 0x1301: false} {
		if greased(v) != want {
			t.Errorf("%04x", v)
		}
	}
}

func TestAnHTTPSDecoyTellsHowItWasGreetedOnlyToWhoTakesIt(t *testing.T) {
	m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{}, Listeners: []wire.Listener{{ID: "decoy", Protocol: "https", Port: intPtr(0)}}}
	for _, takes := range []bool{true, false} {
		e, rec := start(t, m, 1, func(e *Engine) { e.SetDetail(true); e.SetCapture(2, "research"); e.SetSigns(takes) })
		c, err := tls.Dial("tcp", e.addr("decoy"), &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- our own decoy
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "GET /x HTTP/1.1\r\nHost: a\r\nUser-Agent: Mozilla/5.0 Chrome/131.0.0.0\r\n\r\n")
		io.ReadAll(c)
		c.Close()
		signs := rec.next(t).Detail.HTTP.TLS
		if takes != (signs != nil) || takes && (signs.Grease || len(signs.FP) != 16) {
			t.Fatalf("takes %t: %+v", takes, signs)
		}
	}
}

func TestHowALineIsTyped(t *testing.T) {
	e, rec := trailed(t, "telnet", "svc", "Kq7PmZ2wXt9RbL")
	how := func(slow bool) map[string]string {
		c := dial(t, e.addr("decoy"))
		defer c.Close()
		go io.Copy(io.Discard, c)
		say := func(line string) {
			time.Sleep(20 * time.Millisecond)
			if !slow {
				c.Write([]byte(line))
				return
			}
			for _, b := range []byte(line) {
				c.Write([]byte{b})
				time.Sleep(3 * time.Millisecond)
			}
		}
		for _, line := range []string{"root\r\n", "admin123\r\n", "id\r\n", "uname -a\r\n", "ls /tmp\r\n", "exit\r\n"} {
			say(line)
		}
		return rec.next(t).Detail.Stream.Facts
	}
	if got := how(false); got["typed"] != "whole lines" || got["pause_ms"] == "" {
		t.Errorf("a program: %+v", got)
	}
	if got := how(true); got["typed"] != "by hand" {
		t.Errorf("a person: %+v", got)
	}
}

func TestHowALineIsTypedOverSSH(t *testing.T) {
	if _, err := exec.LookPath("sshpass"); err != nil {
		t.Skip("no sshpass")
	}
	e, rec := trailed(t, "ssh", "deploy", three[1].Password)
	_, port, _ := strings.Cut(e.addr("decoy"), ":")
	cmd := exec.Command("sshpass", "-p", three[1].Password, "ssh", "-tt", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-p", port, "deploy@127.0.0.1")
	in, _ := cmd.StdinPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"id\n", "uname -a\n", "cat notes.txt\n", "exit\n"} {
		time.Sleep(120 * time.Millisecond)
		io.WriteString(in, line)
	}
	cmd.Wait()
	rec.next(t) // the sign-in, told at once
	if got := rec.next(t).Detail.Stream.Facts; got["typed"] != "whole lines" && got["typed"] != "mixed" {
		t.Errorf("%+v", got)
	}
}
