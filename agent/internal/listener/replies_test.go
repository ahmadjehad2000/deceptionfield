package listener

import (
	"strings"
	"sync"
	"testing"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

type fakeModel struct {
	mu    sync.Mutex
	calls []wire.ReplyRequest
	text  func(surface, input string) string
}

func (m *fakeModel) reply(surface, session, input string, persona map[string]string) (string, bool) {
	m.mu.Lock()
	m.calls = append(m.calls, wire.ReplyRequest{Surface: surface, Session: session, Input: input, Persona: persona})
	m.mu.Unlock()
	t := m.text(surface, input)
	return t, t != ""
}

func replyEngine(t *testing.T, protocol, level string, m *fakeModel) (string, *recorder) {
	t.Helper()
	mf := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{},
		Listeners: []wire.Listener{{ID: "decoy", Protocol: protocol, Port: intPtr(0)}}}
	e, rec := start(t, mf, 1, func(e *Engine) { e.SetDetail(true); e.SetCapture(2, level); e.SetReplier(m.reply) })
	return e.addr("decoy"), rec
}

func TestShellAsksTheModelForUnknownCommands(t *testing.T) {
	m := &fakeModel{text: func(_, in string) string {
		if strings.HasPrefix(in, "nvidia-smi") {
			return "NVIDIA-SMI 535.104.05\nNo devices were found\x07"
		}
		return ""
	}}
	addr, rec := replyEngine(t, "telnet", "research", m)
	got := exchange(t, addr, "root\r\nroot\r\nnvidia-smi -L\r\nfoo\r\nexit\r\n")
	if !strings.Contains(got, "NVIDIA-SMI 535.104.05\r\nNo devices were found\r\n") || strings.Contains(got, "\x07") ||
		!strings.Contains(got, "bash: foo: command not found") {
		t.Fatalf("%q", got)
	}
	ev := rec.next(t)
	if ev.Detail.Stream.Facts["generated"] != "1" {
		t.Fatalf("%+v", ev.Detail.Stream.Facts)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.calls) != 2 || m.calls[0].Surface != "shell" || m.calls[0].Session == "" || m.calls[0].Session != m.calls[1].Session ||
		m.calls[0].Persona["os"] == "" {
		t.Fatalf("%+v", m.calls)
	}
}

func TestStandardCaptureNeverAsks(t *testing.T) {
	m := &fakeModel{text: func(string, string) string { return "x" }}
	addr, rec := replyEngine(t, "ollama", "standard", m)
	exchange(t, addr, httpRequest("POST", "/api/generate", `{"model":"m","prompt":"hi"}`, "Connection: close"))
	rec.next(t)
	if len(m.calls) != 0 {
		t.Fatalf("%+v", m.calls)
	}
}

func TestOllamaAnswersWithTheModel(t *testing.T) {
	m := &fakeModel{text: func(_, in string) string { return `Sure: "quoted" and a newline` + "\n" }}
	addr, rec := replyEngine(t, "ollama", "research", m)
	_, name, _ := strings.Cut(exchange(t, addr, httpRequest("GET", "/api/tags", "", "Connection: close")), `"name":"`)
	rec.next(t)
	name, _, _ = strings.Cut(name, `"`)
	got := exchange(t, addr, httpRequest("POST", "/api/chat", `{"model":"`+name+`","stream":false,"messages":[{"role":"user","content":"hi"}]}`, "Connection: close"))
	if !strings.Contains(got, `"content":"Sure: \"quoted\" and a newline\n"`) {
		t.Fatalf("%q", got)
	}
	if rec.next(t).Detail.Stream.Facts["generated"] != "1" || m.calls[0].Input != "user: hi" || m.calls[0].Surface != "ai-api" {
		t.Fatalf("%+v", m.calls)
	}
}

func TestPOP3MessagesAreWrittenOnceAndDotStuffed(t *testing.T) {
	m := &fakeModel{text: func(_, in string) string {
		return "From: ceo@corp.local\nSubject: Wire\n\nPlease pay today.\n.hidden\n"
	}}
	addr, _ := replyEngine(t, "pop3", "research", m)
	got := exchange(t, addr, "USER a\r\nPASS b\r\nRETR 1\r\nRETR 1\r\nQUIT\r\n")
	if strings.Count(got, "Please pay today.") != 2 || !strings.Contains(got, "\r\n..hidden\r\n") {
		t.Fatalf("%q", got)
	}
	if len(m.calls) != 1 {
		t.Fatalf("asked %d times", len(m.calls))
	}
}

func TestHTTPDecoyUnknownPathGetsAPage(t *testing.T) {
	m := &fakeModel{text: func(_, in string) string { return "<html><title>Admin</title></html>" }}
	e, rec := start(t, &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{},
		Listeners: []wire.Listener{{ID: "web", Protocol: "http", Port: intPtr(0)}}}, 1,
		func(e *Engine) { e.SetDetail(true); e.SetCapture(2, "research"); e.SetReplier(m.reply) })
	got := get(t, e, "GET", "/admin/login.php")
	if !strings.HasPrefix(got, "HTTP/1.1 200 OK") || !strings.Contains(got, "text/html") || !strings.HasSuffix(got, "</html>") {
		t.Fatalf("%q", got)
	}
	ev := rec.next(t)
	if ev.Outcome != "missing" || !ev.Detail.HTTP.Generated || m.calls[0].Input != "GET /admin/login.php" {
		t.Fatalf("%+v %+v", ev, ev.Detail.HTTP)
	}
	e.SetReplier(nil)
	if got := get(t, e, "GET", "/admin/login.php"); !strings.HasPrefix(got, "HTTP/1.1 404 Not Found") {
		t.Fatalf("%q", got)
	}
}

func TestRepliesPerConversationAreCapped(t *testing.T) {
	var rs replyState
	n := 0
	r := func(string, string, string, map[string]string) (string, bool) { n++; return "ok", true }
	for i := 0; i < repliesPerConv+5; i++ {
		rs.ask(r, "shell", strings.Repeat("x", 5000), nil)
	}
	if n != repliesPerConv || rs.generated != repliesPerConv {
		t.Fatalf("%d asked", n)
	}
	if got := cleanReply("a\x00b\x1b[31mc\r\n\u0085d"); got != "ab[31mc\r\nd" {
		t.Fatalf("%q", got)
	}
}
