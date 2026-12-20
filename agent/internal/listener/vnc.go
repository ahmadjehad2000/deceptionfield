package listener

import (
	"crypto/rand"
	"encoding/hex"
	"strings"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The VNC decoy (RFB 3.8, port 5900): it offers VNC authentication, sends a
// challenge, reads the response (for the manager to test against the
// client's honey passwords and fingerprint) and fails it.

func serveVNC(cv *conv, h hit) *wire.Detail {
	version := ""
	chosen := ""
	var cred *wire.Credential
	finish := func() *wire.Detail {
		d := cv.detail(facts("version", version, "security", chosen), fingerprint("vnc", version, chosen))
		d.Credential = cred
		return d
	}
	if cv.write([]byte("RFB 003.008\n")) != nil {
		return finish()
	}
	cv.round()
	v, err := cv.read(12)
	if err != nil {
		return finish()
	}
	version = strings.TrimSpace(printable(v, 12))
	if strings.HasPrefix(version, "RFB 003.003") {
		challenge := make([]byte, 16)
		rand.Read(challenge)
		if cv.write(append([]byte{0, 0, 0, 2}, challenge...)) != nil {
			return finish()
		}
		return vncResponse(cv, challenge, &cred, finish)
	}
	if cv.write([]byte{1, 2}) != nil { // one security type: VNC authentication
		return finish()
	}
	cv.round()
	t, err := cv.read(1)
	if err != nil {
		return finish()
	}
	chosen = map[byte]string{1: "none", 2: "vnc"}[t[0]]
	if chosen == "" {
		chosen = hex.EncodeToString(t)
	}
	if t[0] != 2 {
		cv.write(append([]byte{0, 0, 0, 1, 0, 0, 0, 22}, "Authentication failure"...))
		return finish()
	}
	challenge := make([]byte, 16)
	rand.Read(challenge)
	if cv.write(challenge) != nil {
		return finish()
	}
	return vncResponse(cv, challenge, &cred, finish)
}

func vncResponse(cv *conv, challenge []byte, cred **wire.Credential, finish func() *wire.Detail) *wire.Detail {
	cv.round()
	response, err := cv.read(16)
	if err != nil {
		return finish()
	}
	c := protoCredential("vnc", "", nil)
	c.Challenge = &wire.Challenge{Scheme: "vnc", Challenge: hex.EncodeToString(challenge), Response: hex.EncodeToString(response)}
	*cred = c
	cv.write(append([]byte{0, 0, 0, 1, 0, 0, 0, 22}, "Authentication failure"...))
	return finish()
}
