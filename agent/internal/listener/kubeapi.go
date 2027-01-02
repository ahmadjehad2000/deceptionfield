package listener

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The Kubernetes API decoy (HTTPS, port 6443): /version, /api and /apis
// answer as an API server does, everything else is 401 without a bearer
// token and 403 with one. A bearer token is a credential: its digest lets the
// manager match a planted service-account token.

func serveKubeAPI(cv *conv, h hit) *wire.Detail {
	config, err := serverTLS("kube-apiserver", cv.persona())
	if err != nil {
		return cv.detail(nil, "")
	}
	var greet tlsSigns
	server := tls.Server(&countingConn{Conn: cv.c, cv: cv}, hears(config, &greet))
	if err := server.Handshake(); err != nil {
		if spokeHTTP(err) {
			cv.writeRaw([]byte("HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n"))
		}
		return cv.detail(facts("tls", "failed"), "")
	}
	cv.swapRaw(server)
	var requests []string
	ua := ""
	var cred *wire.Credential
	finish := func() *wire.Detail {
		d := cv.detail(facts("requests", strings.Join(requests, " "), "user_agent", ua, "tls_fp", greet.fp, "tls_grease", map[bool]string{true: "yes", false: "no"}[greet.grease]), fingerprint("kube-api", uaFamily(ua)))
		d.Credential = cred
		return d
	}
	for cv.round() == nil {
		line, err := cv.line(2048)
		if err != nil {
			return finish()
		}
		method, rest, _ := strings.Cut(line, " ")
		target, version, _ := strings.Cut(rest, " ")
		if !strings.HasPrefix(version, "HTTP/") {
			cv.writeRaw([]byte(goRefuses("400 Bad Request")))
			return finish()
		}
		path, _, _ := strings.Cut(target, "?")
		bearer := ""
		length := 0
		for i := 0; i < 64; i++ {
			header, err := cv.line(4096)
			if err != nil {
				return finish()
			}
			if header == "" {
				break
			}
			name, value, _ := strings.Cut(header, ":")
			value = strings.TrimSpace(value)
			switch strings.ToLower(name) {
			case "authorization":
				if scheme, token, ok := strings.Cut(value, " "); ok && strings.EqualFold(scheme, "bearer") {
					bearer = token
				}
			case "user-agent":
				ua = printable([]byte(value), textMax)
			case "content-length":
				fmt.Sscanf(value, "%d", &length)
			}
		}
		if length > 0 {
			cv.skip(min(length, webSentMax))
		}
		if len(requests) < 8 {
			requests = append(requests, printable([]byte(method+" "+path), 120))
		}
		if bearer != "" {
			cv.signIn(&cred, protoCredential("bearer", "", []byte(bearer)), finish)
		}
		status, body := kubeAnswer(path, bearer != "", cv.persona(), cv.local.String())
		reply := fmt.Sprintf("HTTP/1.1 %s\r\nAudit-Id: %s\r\nCache-Control: no-cache, private\r\nContent-Type: application/json\r\nX-Kubernetes-Pf-Flowschema-Uid: %s\r\nX-Kubernetes-Pf-Prioritylevel-Uid: %s\r\nContent-Length: %d\r\n\r\n%s",
			status, newUUID(), cv.persona().objectUID("flowschema"), cv.persona().objectUID("prioritylevel"), len(body), body)
		if cv.writeRaw([]byte(reply)) != nil {
			return finish()
		}
	}
	return finish()
}

func kubeAnswer(path string, bearer bool, p *Persona, local string) (string, string) {
	switch path {
	case "/version":
		build := kubeBuilds[p.Kube]
		minor := strings.Split(p.Kube, ".")[1]
		return "200 OK", fmt.Sprintf(`{"major":"1","minor":"%s","gitVersion":"%s","gitCommit":"%s","gitTreeState":"clean","buildDate":"%s","goVersion":"%s","compiler":"gc","platform":"linux/amd64"}`,
			minor, p.Kube, p.KubeCommit, build.date, build.golang)
	case "/healthz", "/livez", "/readyz":
		return "200 OK", "ok"
	case "/api":
		return "200 OK", fmt.Sprintf(`{"kind":"APIVersions","versions":["v1"],"serverAddressByClientCIDRs":[{"clientCIDR":"0.0.0.0/0","serverAddress":"%s"}]}`, local)
	case "/apis":
		return "200 OK", `{"kind":"APIGroupList","apiVersion":"v1","groups":[{"name":"apps","versions":[{"groupVersion":"apps/v1","version":"v1"}],"preferredVersion":{"groupVersion":"apps/v1","version":"v1"}}]}`
	}
	if !bearer {
		return "401 Unauthorized", `{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"Unauthorized","reason":"Unauthorized","code":401}`
	}
	return "403 Forbidden", fmt.Sprintf(`{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"forbidden: User \"system:serviceaccount:default:default\" cannot get path \"%s\"","reason":"Forbidden","details":{},"code":403}`,
		strings.ReplaceAll(printable([]byte(path), 120), `"`, ""))
}

func uaFamily(ua string) string {
	name, _, _ := bytes.Cut([]byte(ua), []byte("/"))
	return string(name)
}

// kubeBuilds are the Go version, build date and commit of each Kubernetes
// release a persona may claim, as the released programs say them (`kubectl
// version` from dl.k8s.io).
var kubeBuilds = map[string]struct{ golang, date, commit string }{
	"v1.28.12": {"go1.22.5", "2024-07-16T23:59:36Z", "4f9fa10f0e4ccf1d4bf5e7599d0cad25a98bb6bf"},
	"v1.29.7":  {"go1.22.5", "2024-07-17T00:06:19Z", "4e4a18878ce330fefda1dc46acca88ba355e9ce7"},
	"v1.30.4":  {"go1.22.5", "2024-08-14T19:04:15Z", "a51b3b711150f57ffc1f526a640ec058514ed596"},
	"v1.31.1":  {"go1.22.6", "2024-09-11T21:28:00Z", "948afe5ca072329a73c8e79ed5938717a5cb3d21"},
}
