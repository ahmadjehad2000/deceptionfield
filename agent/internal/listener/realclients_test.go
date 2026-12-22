package listener

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Real clients against the decoys, where they are installed: psql, curl and
// Python's smtplib, poplib and psycopg. Run with DF_REAL_CLIENTS=1 (and
// DF_PYTHON naming a Python with psycopg for the last).
func TestRealClients(t *testing.T) {
	if os.Getenv("DF_REAL_CLIENTS") == "" {
		t.Skip("set DF_REAL_CLIENTS=1")
	}
	py := os.Getenv("DF_PYTHON")
	if py == "" {
		py = "python3"
	}
	run := func(name string, args ...string) string {
		out, _ := exec.Command(name, args...).CombinedOutput()
		return string(out)
	}
	port := func(addr string) string { _, p, _ := net.SplitHostPort(addr); return p }

	if _, err := exec.LookPath("psql"); err == nil {
		addr, rec := protoEngine(t, "postgres", "research")
		cmd := exec.Command("psql", "-h", "127.0.0.1", "-p", port(addr), "-U", "admin", "-d", "prod", "-w", "-c", "select version();")
		cmd.Env = append(os.Environ(), "PGPASSWORD=Hunter2!", "PGSSLMODE=prefer", "PGCONNECT_TIMEOUT=3")
		out, _ := cmd.CombinedOutput()
		if !strings.Contains(string(out), " on x86_64-") || !strings.Contains(string(out), "PostgreSQL 1") {
			t.Errorf("psql: %s", out)
		}
		if p := rec.next(t).Detail.Credential.Password; p == nil || *p != "Hunter2!" {
			t.Errorf("psql password %v", p)
		}
	}
	if _, err := exec.LookPath("curl"); err == nil {
		addr, rec := protoEngine(t, "elasticsearch", "research")
		if out := run("curl", "-s", "-m", "3", "http://"+addr+"/_cat/indices?v"); !strings.Contains(out, "docs.count") || strings.Count(out, "green") < 3 {
			t.Errorf("curl elasticsearch: %s", out)
		}
		rec.next(t)
		addr, rec = protoEngine(t, "ollama", "research")
		if out := run("curl", "-s", "-m", "3", "http://"+addr+"/api/chat", "-d", `{"model":"llama3.1:8b","messages":[{"role":"user","content":"hi"}],"stream":false}`); !strings.Contains(out, `"done":true`) {
			t.Errorf("curl ollama: %s", out)
		}
		if f := rec.next(t).Detail.Stream.Facts; f["prompt"] != "yes" {
			t.Errorf("ollama %+v", f)
		}
		addr, _ = protoEngine(t, "docker-api", "research")
		if out := run("curl", "-s", "-m", "3", "http://"+addr+"/v1.43/version"); !strings.Contains(out, `"ApiVersion":"1.4`) || !strings.Contains(out, `"Components"`) {
			t.Errorf("curl docker: %s", out)
		}
	}
	addr, rec := protoEngine(t, "smtp", "research")
	script := `import smtplib,sys
s=smtplib.SMTP("127.0.0.1",int(sys.argv[1]),timeout=3); s.ehlo(); s.login("finance@corp.local","Winter2026")
s.sendmail("a@corp.local",["x@example.org"],"Subject: t\r\n\r\nhttp://203.0.113.2/z\r\n"); s.quit(); print("sent")`
	if out := run(py, "-c", script, port(addr)); !strings.Contains(out, "sent") {
		t.Errorf("smtplib: %s", out)
	}
	if p := rec.next(t).Detail.Credential.Password; p == nil || *p != "Winter2026" {
		t.Errorf("smtp password %v", p)
	}
	addr, rec = protoEngine(t, "pop3", "research")
	script = `import poplib,sys
p=poplib.POP3("127.0.0.1",int(sys.argv[1]),timeout=3); p.user("finance"); p.pass_("Winter2026"); print(p.stat()); print(b"".join(p.retr(1)[1])); p.quit()`
	if out := run(py, "-c", script, port(addr)); !strings.Contains(out, "VPN certificate") {
		t.Errorf("poplib: %s", out)
	}
	rec.next(t)
	addr, rec = protoEngine(t, "postgres", "standard")
	script = `import psycopg,sys
try:
    psycopg.connect(host="127.0.0.1",port=int(sys.argv[1]),user="svc",password="pw1",dbname="x",connect_timeout=3)
except Exception as e: print(type(e).__name__, e)`
	if out := run(py, "-c", script, port(addr)); strings.Contains(out, "No module") {
		t.Log("psycopg not installed")
	} else if !strings.Contains(out, "password authentication failed") {
		t.Errorf("psycopg: %s", out)
	} else if c := rec.next(t).Detail.Credential; c.Username != "svc" || *c.PasswordLength != 3 {
		t.Errorf("psycopg %+v", c)
	}
}
