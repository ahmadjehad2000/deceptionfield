package listener

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The RDP decoy (port 3389): it reads the X.224 connection request (the
// mstshash cookie names a user, the requested protocols describe the
// client), asks for Network Level Authentication, and over TLS runs NTLM
// inside CredSSP until the client's AUTHENTICATE, then closes. A client that
// cannot do NLA is told the server requires it.

const (
	rdpProtocolSSL    = 1
	rdpProtocolHybrid = 2
	rdpHybridEx       = 8
)

func readTPKT(cv *conv) ([]byte, error) {
	if err := cv.round(); err != nil {
		return nil, err
	}
	head, err := cv.read(4)
	if err != nil || head[0] != 3 {
		return nil, errLimit
	}
	n := int(binary.BigEndian.Uint16(head[2:]))
	if n < 4 {
		return nil, errLimit
	}
	return cv.read(n - 4)
}

func tpkt(body []byte) []byte {
	n := len(body) + 4
	return append([]byte{3, 0, byte(n >> 8), byte(n)}, body...)
}

// rdpConfirm is the X.224 connection confirm, with an RDP_NEG_RSP selecting
// protocol, or an RDP_NEG_FAILURE when failure is not zero.
func rdpConfirm(protocol, failure uint32) []byte {
	neg := []byte{2, 0x1f, 8, 0}
	value := protocol
	if failure != 0 {
		neg, value = []byte{3, 0, 8, 0}, failure
	}
	neg = binary.LittleEndian.AppendUint32(neg, value)
	x224 := append([]byte{byte(6 + len(neg)), 0xd0, 0, 0, 0x12, 0x34, 0}, neg...)
	return tpkt(x224)
}

// tsRequest is a CredSSP TSRequest carrying one NTLM token.
func tsRequest(token []byte) []byte {
	return der(0x30, der(0xa0, derInt(6)), der(0xa1, der(0x30, der(0x30, der(0xa0, der(0x04, token))))))
}

func serveRDP(cv *conv, h hit) *wire.Detail {
	request, err := readTPKT(cv)
	if err != nil || len(request) < 7 || request[1] != 0xe0 {
		return cv.detail(nil, "")
	}
	x224 := request[7:]
	cookie, requested := "", uint32(0)
	if i := bytes.Index(x224, []byte("Cookie: mstshash=")); i >= 0 {
		rest := x224[i+len("Cookie: mstshash="):]
		if j := bytes.Index(rest, []byte("\r\n")); j >= 0 {
			cookie, x224 = string(rest[:j]), rest[j+2:]
		}
	} else if i := bytes.Index(x224, []byte("\r\n")); i >= 0 && bytes.HasPrefix(x224, []byte("Cookie:")) {
		x224 = x224[i+2:]
	}
	negotiated := len(x224) >= 8 && x224[0] == 1
	if negotiated {
		requested = binary.LittleEndian.Uint32(x224[4:])
	}
	f := facts("requested", fmt.Sprintf("%d", requested), "cookie", cookie)
	tool := fingerprint("rdp", fmt.Sprint(negotiated), fmt.Sprint(requested), fmt.Sprint(cookie != ""))
	var cred *wire.Credential
	if cookie != "" {
		cred = protoCredential("rdp-cookie", cookie, nil)
	}
	finish := func() *wire.Detail {
		d := cv.detail(f, tool)
		d.Credential = cred
		return d
	}
	if requested&(rdpProtocolHybrid|rdpHybridEx) == 0 {
		cv.write(rdpConfirm(0, 5)) // HYBRID_REQUIRED_BY_SERVER
		return finish()
	}
	if cv.write(rdpConfirm(rdpProtocolHybrid, 0)) != nil {
		return finish()
	}
	domain, host := names(h.p.listener.Banner, cv.persona())
	config, err := serverTLS(host+"."+strings.ToLower(domain)+".local", cv.persona())
	if err != nil {
		return finish()
	}
	server := tls.Server(&countingConn{Conn: cv.c, cv: cv}, config)
	if server.Handshake() != nil {
		return finish()
	}
	f["tls"] = tlsVersionName(server.ConnectionState().Version)
	cv.swapRaw(server)
	ntlm := newNTLM(h.p.listener.Banner, cv.persona())
	for i := 0; i < 3; i++ {
		if cv.round() != nil {
			break
		}
		msg, err := readDER(cv)
		if err != nil {
			break
		}
		reply, got, fp := ntlm.exchange(msg)
		if got != nil {
			if cookie != "" && got.Username == "" {
				got.Username = cookie
			}
			cred, tool = got, fingerprint("rdp", fmt.Sprint(requested), fp)
			break
		}
		if reply == nil || cv.writeRaw(tsRequest(ntlmMessage(reply, 2))) != nil {
			break
		}
	}
	return finish()
}

func tlsVersionName(v uint16) string {
	return strings.TrimPrefix(tls.VersionName(v), "TLS ")
}

// readDER reads one DER element (a TSRequest) from the connection.
func readDER(cv *conv) ([]byte, error) {
	head, err := cv.read(2)
	if err != nil {
		return nil, err
	}
	n := int(head[1])
	extra := []byte{}
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 3 {
			return nil, errBER
		}
		if extra, err = cv.read(k); err != nil {
			return nil, err
		}
		n = 0
		for _, c := range extra {
			n = n<<8 | int(c)
		}
	}
	body, err := cv.read(n)
	return append(append(head, extra...), body...), err
}
