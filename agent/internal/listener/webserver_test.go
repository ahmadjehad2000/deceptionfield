package listener

import (
	"crypto/tls"
	"net"
	"strings"
	"testing"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// What each server says itself, word for word, as its makers ship it.
func TestTheWebDecoysErrorsAreThoseOfTheServerItNames(t *testing.T) {
	at := func(name string) webServer { return webServer{name: name, host: "10.0.0.5", port: 80} }
	for _, c := range []struct{ name, status, want string }{
		{"nginx/1.24.0 (Ubuntu)", "404 Not Found", "HTTP/1.1 404 Not Found\r\nServer: nginx/1.24.0 (Ubuntu)\r\nDate: now\r\nContent-Type: text/html\r\nContent-Length: 162\r\nConnection: close\r\n\r\n" +
			"<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.24.0 (Ubuntu)</center>\r\n</body>\r\n</html>\r\n"},
		{"Apache/2.4.58 (Ubuntu)", "404 Not Found", "HTTP/1.1 404 Not Found\r\nDate: now\r\nServer: Apache/2.4.58 (Ubuntu)\r\nContent-Length: 270\r\nConnection: close\r\nContent-Type: text/html; charset=iso-8859-1\r\n\r\n" +
			"<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n" +
			"<hr>\n<address>Apache/2.4.58 (Ubuntu) Server at 10.0.0.5 Port 80</address>\n</body></html>\n"},
		{"Apache/2.4.57 (Rocky Linux)", "404 Not Found", "HTTP/1.1 404 Not Found\r\nDate: now\r\nServer: Apache/2.4.57 (Rocky Linux)\r\nContent-Length: 196\r\nConnection: close\r\nContent-Type: text/html; charset=iso-8859-1\r\n\r\n" +
			"<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n</body></html>\n"},
	} {
		if got := dated(at(c.name).refuse(c.status, "", false)); got != c.want {
			t.Errorf("%s\n got %q\nwant %q", c.name, got, c.want)
		}
	}
	if _, body := at("Microsoft-IIS/10.0").page("404 Not Found"); len(body) != 1245 {
		t.Errorf("IIS' page has 1245 bytes, this one %d", len(body))
	}
	if got := at("Microsoft-IIS/10.0").refuse("400 Bad Request", "", false); !strings.Contains(got, "Server: Microsoft-HTTPAPI/2.0\r\n") || !strings.Contains(got, "Content-Length: 326\r\n") {
		t.Errorf("Windows' web layer: %q", got)
	}
}

// A page that shows what the client sent must not carry its HTML.
func TestAnErrorPageCarriesNobodysHTML(t *testing.T) {
	s := webServer{name: "Apache/2.4.58 (Ubuntu)", host: "<script>alert(1)</script>", port: 80}
	if _, body := s.page("404 Not Found"); strings.Contains(body, "<script>") {
		t.Fatal(body)
	}
}

// What the originals say to what is no HTTP: measured on Go's net/http.
func TestNonsenseGetsTheAnswerOfTheOriginal(t *testing.T) {
	const bad = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request"
	var ls []wire.Listener
	for _, p := range []string{"ollama", "docker-api", "openai-api", "kube-api", "https", "postgres", "mongodb"} {
		ls = append(ls, wire.Listener{ID: p, Protocol: p, Port: intPtr(0)})
	}
	e, _ := start(t, &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{}, Listeners: ls}, 1)
	for _, c := range []struct{ decoy, sent, want string }{
		{"ollama", "\r\n\r\n", bad}, {"docker-api", "HELP\r\n", bad},
		{"ollama", "GET / HTTP/1.1\r\n\r\n", strings.ReplaceAll(bad, "400 Bad Request", "400 Bad Request: missing required Host header")},
		{"kube-api", "GET / HTTP/1.0\r\n\r\n", "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n"},
	} {
		if got := exchange(t, e.addr(c.decoy), c.sent); got != c.want {
			t.Errorf("%s: %q answered %q", c.decoy, c.sent, got)
		}
	}
	for _, c := range []struct{ decoy, sent, want string }{
		{"openai-api", "HELP\r\n", "Invalid HTTP request received."},
		{"postgres", "\x00\x00\x00\x08\x00\x04\x00\x00", "unsupported frontend protocol 4.0: server supports 3.0 to 3.0\x00Fpostmaster.c\x00L2169\x00RProcessStartupPacket"},
		{"mongodb", "\x41\x00\x00\x00\x3a\x30\x00\x00\xff\xff\xff\xff\xd4\x07\x00\x00\x00\x00\x00\x00test.$cmd\x00\x00\x00\x00\x00\xff\xff\xff\xff\x1b\x00\x00\x00\x01serverStatus\x00\x00\x00\x00\x00\x00\x00\xf0\x3f\x00", "Unsupported OP_QUERY command: serverStatus."},
	} {
		if got := exchange(t, e.addr(c.decoy), c.sent); !strings.Contains(got, c.want) {
			t.Errorf("%s: %q answered %q", c.decoy, c.sent, got)
		}
	}
	if got := exchange(t, e.addr("https"), "GET / HTTP/1.0\r\n\r\n"); !strings.Contains(strings.ToLower(got), "plain http") && e.who().TTL != 128 {
		t.Errorf("plain HTTP on the port for HTTPS: %q", got)
	}
	raw, err := net.Dial("tcp", e.addr("kube-api"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
	c.Write([]byte("HELP\r\n"))
	got := make([]byte, 512)
	n, _ := c.Read(got)
	if string(got[:n]) != bad {
		t.Errorf("Kubernetes: %q", got[:n])
	}
}

// nmap calls these twelve bytes "Linux telnetd", and the four that were sent
// before "Cisco router telnetd".
func TestTelnetGreetsAsLinuxDoes(t *testing.T) {
	e, _ := start(t, &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{}, Listeners: []wire.Listener{{ID: "t", Protocol: "telnet", Port: intPtr(0)}}}, 1)
	c, err := net.Dial("tcp", e.addr("t"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got := make([]byte, 256)
	n, _ := c.Read(got)
	if string(got[:n]) != "\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27" {
		t.Fatalf("%q", got[:n])
	}
	c.Write([]byte("\xff\xfb\x18\xff\xfb\x20\xff\xfc\x23\xff\xfb\x27")) // As a client answers.
	said := ""
	for !strings.Contains(said, "login: ") {
		n, err := c.Read(got)
		if err != nil {
			t.Fatalf("%q, then %v", said, err)
		}
		said += string(got[:n])
	}
}
