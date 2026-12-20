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
	config, err := serverTLS()
	if err != nil {
		return cv.detail(nil, "")
	}
	server := tls.Server(&countingConn{Conn: cv.c, cv: cv}, config)
	if server.Handshake() != nil {
		return cv.detail(facts("tls", "failed"), "")
	}
	cv.swapRaw(server)
	var requests []string
	ua := ""
	var cred *wire.Credential
	finish := func() *wire.Detail {
		d := cv.detail(facts("requests", strings.Join(requests, " "), "user_agent", ua), fingerprint("kube-api", uaFamily(ua)))
		d.Credential = cred
		return d
	}
	for cv.round() == nil {
		line, err := cv.line(2048)
		if err != nil || line == "" {
			return finish()
		}
		method, rest, _ := strings.Cut(line, " ")
		target, _, _ := strings.Cut(rest, " ")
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
		if length > 0 && length <= protoReadMax {
			cv.read(length)
		}
		if len(requests) < 8 {
			requests = append(requests, printable([]byte(method+" "+path), 120))
		}
		if bearer != "" && cred == nil {
			cred = protoCredential("bearer", "", []byte(bearer))
		}
		status, body := kubeAnswer(path, bearer != "")
		reply := fmt.Sprintf("HTTP/1.1 %s\r\nAudit-Id: %s\r\nCache-Control: no-cache, private\r\nContent-Type: application/json\r\nX-Kubernetes-Pf-Flowschema-Uid: 7c8a2d4e-1f3b-4c5d-9e6f-0a1b2c3d4e5f\r\nContent-Length: %d\r\n\r\n%s",
			status, newUUID(), len(body), body)
		if cv.writeRaw([]byte(reply)) != nil {
			return finish()
		}
	}
	return finish()
}

func kubeAnswer(path string, bearer bool) (string, string) {
	switch path {
	case "/version":
		return "200 OK", `{"major":"1","minor":"29","gitVersion":"v1.29.4","gitCommit":"55019c83b0fd51ef4ced8c29eec2c4847f896e74","gitTreeState":"clean","buildDate":"2024-04-16T15:03:30Z","goVersion":"go1.21.9","compiler":"gc","platform":"linux/amd64"}`
	case "/healthz", "/livez", "/readyz":
		return "200 OK", "ok"
	case "/api":
		return "200 OK", `{"kind":"APIVersions","versions":["v1"],"serverAddressByClientCIDRs":[{"clientCIDR":"0.0.0.0/0","serverAddress":"10.0.0.10:6443"}]}`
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
