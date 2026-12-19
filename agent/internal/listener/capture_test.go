package listener

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

const tried = "Winter2026!-real"

func detailOn(e *Engine) { e.SetDetail(true) }

// asJSON is the event as the manager would receive it.
func asJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestRefusedPostKeepsTheSignInWithinCapsAndNeverThePassword(t *testing.T) {
	e, rec := start(t, manifest(), 4, detailOn)
	query := "&" + strings.Repeat("n", 100) + "=1"
	for i := 0; i < 40; i++ {
		query += "&k" + strconv.Itoa(i) + "=secret-value"
	}
	body := "username=j.smith&password=" + tried + "&pad=" + strings.Repeat("p", 9000)
	raw := "POST /" + strings.Repeat("a", 600) + "?next=1" + query + " HTTP/1.1\r\n" +
		"Host: files.corp.example\r\nUser-Agent: hydra\x00\x1b[31m" + strings.Repeat("u", 500) + "\r\n" +
		"Cookie: session=COOKIE-VALUE\r\nReferer: https://user:pw@intranet.example/a?token=T\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 9500\r\n\r\n" + body
	if got := exchange(t, e.addr("web"), raw); !strings.HasPrefix(got, "HTTP/1.1 405 ") {
		t.Fatalf("response %q", got)
	}
	ev := rec.next(t)
	if ev.Action != "POST" || ev.Outcome != "refused" || ev.Placement != nil || ev.Detail == nil || ev.Detail.V != 1 {
		t.Fatalf("event %+v", ev)
	}
	h, c := ev.Detail.HTTP, ev.Detail.Credential
	if len(*h.Path) != textMax || len(h.QueryNames) != queryNames || len(h.QueryNames[1]) != queryNameMax {
		t.Errorf("path %d, %d query names, name %d", len(*h.Path), len(h.QueryNames), len(h.QueryNames[1]))
	}
	if ua := h.Headers["user-agent"]; len(ua) != textMax || !strings.HasPrefix(ua, "hydra..[31muuu") {
		t.Errorf("user agent %q", ua)
	}
	if h.Headers["referer"] != "https://intranet.example/a" || h.Headers["cookie"] != "" || len(h.Headers) != 4 {
		t.Errorf("headers %v", h.Headers)
	}
	if h.BodyBytes != bodyReadMax || *h.BodyDeclared != 9500 || !h.Redacted || h.BodySHA256 != "" ||
		!strings.HasPrefix(h.BodyExcerpt, "username=j.smith&password=[redacted]&pad=ppp") || len(h.BodyExcerpt) != excerptMax {
		t.Errorf("body %+v", h)
	}
	sum := sha256.Sum256([]byte(tried))
	if c == nil || c.Method != "form" || c.Username != "j.smith" || *c.PasswordLength != len(tried) ||
		*c.PasswordDigest != hex.EncodeToString(sum[:])[:8] {
		t.Errorf("credential %+v", c)
	}
	sent := asJSON(t, ev)
	for _, secret := range []string{tried, "COOKIE-VALUE", "secret-value", "user:pw", "token=T"} {
		if strings.Contains(sent, secret) {
			t.Errorf("event carries %q: %s", secret, sent)
		}
	}
	if len(sent) > 4096 {
		t.Errorf("event is %d bytes", len(sent))
	}
}

func TestBasicAuthOnAPlacementKeepsTheUserAndNotThePath(t *testing.T) {
	e, rec := start(t, manifest(), 1, detailOn)
	basic := base64.StdEncoding.EncodeToString([]byte("administrator:" + tried))
	exchange(t, e.addr("web"), "GET /reports/q3.txt HTTP/1.1\r\nAuthorization: Basic "+basic+"\r\n\r\n")
	ev := rec.next(t)
	d := ev.Detail
	if ev.Outcome != "served" || d.HTTP.Path != nil || d.HTTP.Auth != "basic" || d.Credential.Method != "basic" ||
		d.Credential.Username != "administrator" || *d.Credential.PasswordLength != len(tried) {
		t.Fatalf("event %s", asJSON(t, ev))
	}
	if sent := asJSON(t, ev); strings.Contains(sent, tried) || strings.Contains(sent, basic) {
		t.Fatalf("event carries the password: %s", sent)
	}
	// A bearer token is named by its scheme only; a JSON sign-in is read by its field names.
	exchange(t, e.addr("web"), "GET /x HTTP/1.1\r\nAuthorization: Bearer abc.def\r\n\r\n")
	if d := rec.next(t).Detail; d.HTTP.Auth != "bearer" || d.Credential != nil {
		t.Fatalf("bearer %s", asJSON(t, d))
	}
	post := `{"Email":"kim@corp.example","password":"` + tried + `"}`
	exchange(t, e.addr("web"), "POST /api/login HTTP/1.1\r\nContent-Length: "+strconv.Itoa(len(post))+"\r\n\r\n"+post)
	d = rec.next(t).Detail
	if d.Credential == nil || d.Credential.Method != "json" || d.Credential.Username != "kim@corp.example" ||
		d.HTTP.BodyExcerpt != `{"Email":"kim@corp.example","password":[redacted]}` {
		t.Fatalf("json %s", asJSON(t, d))
	}
}

func TestTCPKeepsTheFirstBytesWithinCaps(t *testing.T) {
	e, rec := start(t, manifest(), 2)
	payload := "\x00\x1b]0;x\x07<script>" + strings.Repeat("A", 3000)
	if got := exchange(t, e.addr("ban"), payload); got != banner {
		t.Fatalf("banner %q", got)
	}
	first, second := rec.next(t), rec.next(t)
	if first.Action != "connect" || second.Action != "banner" || second.Detail != nil || second.Observed.Before(first.Observed) {
		t.Fatalf("events %+v %+v", first, second)
	}
	s := first.Detail.Stream
	sum := sha256.Sum256([]byte(payload[:streamReadMax]))
	if s.BytesIn != streamReadMax || !s.Truncated || s.BytesOut != len(banner) || s.Redacted ||
		len(s.Excerpt) != excerptMax || !strings.HasPrefix(s.Excerpt, "..]0;x.<script>AAA") ||
		s.Hex != hex.EncodeToString([]byte(payload[:hexBytes])) || s.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("stream %+v", s)
	}
	exchange(t, e.addr("ban"), "USER root\r\nPASS "+tried+"\r\n")
	s = rec.next(t).Detail.Stream
	if !s.Redacted || s.Hex != "" || s.SHA256 != "" || s.Excerpt != "USER root..PASS [redacted].." || s.BytesIn != len(tried)+18 {
		t.Fatalf("redacted stream %+v", s)
	}
	rec.next(t)
	// A client that only connects (a port scan) is recorded with nothing received.
	exchange(t, e.addr("ban"), "")
	if s = rec.next(t).Detail.Stream; s.BytesIn != 0 || s.Excerpt != "" || s.Truncated {
		t.Fatalf("silent stream %+v", s)
	}
}

// The same vectors as tests/test_decoy_detail.py: the two redactions must agree.
func TestASecretIsRedactedWholeInEveryFormItIsSentIn(t *testing.T) {
	for data, kept := range map[string]string{
		`{"user":"a","password":"pa\"ss word","go":1}`:                                     `{"user":"a","password":[redacted],"go":1}`,
		`{"user":"a","password":"never closed, tail`:                                       `{"user":"a","password":[redacted]`,
		"user=a&password=one,two;three}four&go=1":                                          "user=a&password=[redacted]&go=1",
		"user=a&passcode=123456&pin=9911&pw=hunter2":                                       "user=a&passcode=[redacted]&pin=[redacted]&pw=[redacted]",
		"--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2\r\n--b--": `--b..Content-Disposition: form-data; name="password"....[redacted]..--b--`,
		"a1 LOGIN bob hunter2\r\n":                                                         "a1 LOGIN [redacted]..",
		"AUTH hunter2\r\nPING\r\n":                                                         "AUTH [redacted]..PING..",
	} {
		clean, changed := redact([]byte(data))
		if got := printable(clean, excerptMax); !changed || got != kept {
			t.Errorf("redact(%q) = %q, %v; want %q", data, got, changed, kept)
		}
	}
}

// Everything a client controls at its limit, in characters JSON writes as two
// bytes, is still under the manager's bound for a detail (capture.DETAIL_MAX):
// a request cannot make its own event one the manager refuses.
func TestNoRequestCanExceedTheManagersBoundForADetail(t *testing.T) {
	quotes := strings.Repeat(`"`, textMax)
	var names []string
	for i := range queryNames {
		names = append(names, strings.Repeat(`"`, queryNameMax-2)+strconv.Itoa(10+i))
	}
	head := "POST /" + quotes + "?" + strings.Join(names, "&") + " HTTP/1.1\r\n"
	for _, name := range keptHeaders {
		head += name + ": " + quotes + "\r\n"
	}
	head += "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(strings.Repeat(`\`, usernameMax)+":pw")) +
		"\r\nContent-Length: " + strconv.Itoa(bodyReadMax) + "\r\n\r\n"
	target := "/" + quotes + "?" + strings.Join(names, "&")
	d := httpDetail([]byte(head), target, []byte(strings.Repeat(`\`, bodyReadMax)), false)
	if n := len(asJSON(t, d)); n < 7000 || n > 8192 {
		t.Fatalf("worst detail is %d bytes as JSON, want within 8192", n)
	}
	if d.Credential == nil || len(d.Credential.Username) != usernameMax || len(d.HTTP.QueryNames) != queryNames {
		t.Fatalf("detail %+v", d)
	}
}
