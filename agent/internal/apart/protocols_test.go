package apart

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

func unhex(s string) string {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return string(b)
}

// openers is what a client of each protocol says first; "" waits for the
// server, which speaks first.
func openers() map[string]string {
	get := "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"
	dicom := make([]byte, 74)
	dicom[0], dicom[7] = 1, 1
	copy(dicom[10:], "ANY-SCP         ECHOSCU         ")
	items := unhex("10000015") + "1.2.840.10008.3.1.1.1" +
		unhex("2000002e 01000000 30000011") + "1.2.840.10008.1.1" + unhex("40000011") + "1.2.840.10008.1.2" +
		unhex("50000008 51000004 00004000")
	associate := string(dicom) + items
	sized := []byte(associate)
	binary.BigEndian.PutUint32(sized[2:], uint32(len(sized)-6))
	dialects := "\x02NT LM 0.12\x00\x02SMB 2.002\x00\x02SMB 2.???\x00"
	smb := unhex("ff534d42 72 00000000 18 5328 0000 0000000000000000 0000 ffff fffe 0000 0000 00") + string(rune(len(dialects))) + "\x00" + dialects
	return map[string]string{
		"http": get, "https": "", "tcp": "", "ssh": "", "telnet": "", "ftp": "", "mysql": "", "vnc": "", "smtp": "", "pop3": "",
		"kube-api": "", "elasticsearch": get, "docker-api": "GET /version HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n", "ollama": get,
		"openai-api": "GET /v1/models HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n", "comfyui": get, "tr069": get, "ipp": get,
		"redis": "PING\r\n", "memcached": "version\r\n",
		"postgres": unhex("00000008 04d2162f"),
		"mongodb":  unhex("3a000000 01000000 00000000 d4070000 00000000") + "admin.$cmd\x00" + unhex("00000000 ffffffff 13000000 10") + "isMaster\x00" + unhex("01000000 00"),
		"mssql":    unhex("12 01 002f 00000100 00001a00 06010020 00010200 21000103 00220004 04002600 01ff 0b000c38 0000 02 00 00000000 00"),
		"rdp":      unhex("0300 0013 0ee0 0000 0000 0001 0008 0003 0000 00"),
		"smb":      "\x00\x00\x00" + string(rune(len(smb))) + smb,
		"ldap":     unhex("300c 0201 01 6007 0201 03 0400 8000"),
		"mqtt":     unhex("1010 0004") + "MQTT" + unhex("0402 003c 0004") + "test",
		"hl7":      "\x0bMSH|^~\\&|A|B|C|D|20260101||ADT^A01|1|P|2.5\r\x1c\r",
		"adb":      unhex("434e584e 01000001 00100000 07000000 32020000 bcb1a7b1") + "host::\x00",
		"dicom":    string(sized),
		"git":      "0032git-upload-pack /project.git\x00host=myserver.com\x00",
		"snmp":     unhex("3026 0201 01 0406") + "public" + unhex("a019 0201 01 0201 00 0201 00 300e 300c 0608 2b06010201010100 0500"),
		"sip":      "OPTIONS sip:100@h SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5070;branch=z9hG4bK1\r\nFrom: <sip:a@h>;tag=1\r\nTo: <sip:100@h>\r\nCall-ID: 1\r\nCSeq: 1 OPTIONS\r\n\r\n",
	}
}

func hello443(c net.Conn) string {
	s := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- a decoy's own certificate
	s.SetDeadline(time.Now().Add(8 * time.Second))
	if s.Handshake() != nil {
		return ""
	}
	return "handshake"
}

func answers(protocol string, port int, send string) []byte {
	network := "tcp"
	if protocol == "snmp" || protocol == "sip" {
		network = "udp"
	}
	c, err := net.DialTimeout(network, at(port), 5*time.Second)
	if err != nil {
		return nil
	}
	defer c.Close()
	if protocol == "https" || protocol == "kube-api" { // A handshake is an answer.
		if s := hello443(c); s != "" {
			return []byte(s)
		}
		return nil
	}
	patience := 8 * time.Second
	if protocol == "snmp" {
		patience = 100 * time.Millisecond
	}
	c.SetDeadline(time.Now().Add(patience))
	c.Write([]byte(send))
	b := make([]byte, 2048)
	n, _ := c.Read(b)
	return b[:n]
}

// Every decoy answers from the process that can open no connection as it does
// from the agent itself.
func TestEveryDecoyAnswersFromItsOwnProcess(t *testing.T) {
	talk := openers()
	plan := func() *wire.Manifest {
		m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{"a": "hello"},
			Placements: []wire.Placement{{ID: "p", Listener: "http", Asset: "a", Path: "/"}, {ID: "q", Listener: "https", Asset: "a", Path: "/"}}}
		for protocol := range talk {
			port := freePort(t)
			l := wire.Listener{ID: protocol, Protocol: protocol, Port: &port}
			if protocol == "tcp" {
				l.Banner = "220 ready"
			}
			m.Listeners = append(m.Listeners, l)
		}
		return m
	}
	all := func(states map[string]wire.State) map[string][]byte {
		out := map[string][]byte{}
		var mu sync.Mutex
		var wait sync.WaitGroup
		for protocol, send := range talk {
			st := states[protocol]
			if !st.Ready {
				t.Errorf("%s: %s", protocol, st.Reason)
				continue
			}
			wait.Add(1)
			go func() {
				defer wait.Done()
				got := answers(protocol, *st.Port, send)
				mu.Lock()
				defer mu.Unlock()
				out[protocol] = got
			}()
		}
		wait.Wait()
		return out
	}
	r, seen := remote(t)
	e := listener.New("127.0.0.1", func(wire.Event) {})
	defer e.Close()
	e.SetPersona(r.Persona())
	e.SetDetail(true)
	here, apart := all(e.Reconcile(plan(), 1)), all(r.Reconcile(plan(), 1))
	for protocol := range talk {
		a, b := here[protocol], apart[protocol]
		if protocol == "snmp" { // It takes down the community and keeps silent.
			eventually(t, "the SNMP decoy saw nothing", func() bool { return len(seen.of(protocol)) > 0 })
			continue
		}
		if len(a) == 0 {
			t.Errorf("%s does not answer in the agent either: the test asks it wrongly", protocol)
		} else if len(b) == 0 || !bytes.Equal(a[:1], b[:1]) {
			t.Errorf("%s: %.40q in the agent, %.40q in its own process", protocol, a, b)
		}
	}
}
