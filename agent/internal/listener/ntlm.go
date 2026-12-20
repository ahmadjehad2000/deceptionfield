package listener

import (
	"bytes"
	"crypto/md5" // #nosec G501 -- NTLM itself needs it
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// NTLM (MS-NLMP), as the SMB, RDP, LDAP and MSSQL decoys meet it: read the
// client's NEGOTIATE, answer with a CHALLENGE, read its AUTHENTICATE. What
// is kept of the AUTHENTICATE is the user, domain and workstation, the NTLM
// version and flags, the client's OS version, and the challenge-response
// itself for the manager to test against the client's honey passwords and
// fingerprint: it never stores it.

var ntlmSignature = []byte("NTLMSSP\x00")

const (
	ntlmUnicode    = 0x00000001
	ntlmESS        = 0x00080000 // extended session security
	ntlmTargetInfo = 0x00800000
	ntlmVersion    = 0x02000000
)

// ntlmOID is NTLMSSP's mechanism in SPNEGO, 1.3.6.1.4.1.311.2.2.10.
var ntlmOID = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}

// ntlmMessage finds an NTLMSSP message of type kind in a security blob
// (raw, or wrapped in SPNEGO or CredSSP).
func ntlmMessage(blob []byte, kind uint32) []byte {
	i := bytes.Index(blob, ntlmSignature)
	if i < 0 || len(blob)-i < 12 || binary.LittleEndian.Uint32(blob[i+8:]) != kind {
		return nil
	}
	return blob[i:]
}

type ntlmState struct {
	negotiateFlags uint32
	clientVersion  string
	challenge      [8]byte
	domain, host   string
	build          uint16 // the Windows build claimed
	spnego         bool
}

func newNTLM(banner string, p *Persona) *ntlmState {
	s := &ntlmState{build: p.WinBuild}
	rand.Read(s.challenge[:])
	s.domain, s.host = names(banner, p)
	return s
}

// negotiate reads a NEGOTIATE message and returns the CHALLENGE to answer.
func (s *ntlmState) negotiate(msg []byte) []byte {
	if len(msg) >= 16 {
		s.negotiateFlags = binary.LittleEndian.Uint32(msg[12:])
	}
	if s.negotiateFlags&ntlmVersion != 0 && len(msg) >= 40 {
		s.clientVersion = osVersion(msg[32:40])
	}
	return s.challengeMessage()
}

func utf16le(s string) []byte {
	out := make([]byte, 0, 2*len(s))
	for _, r := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, r)
	}
	return out
}

func avPair(id uint16, value []byte) []byte {
	out := binary.LittleEndian.AppendUint16(nil, id)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(value)))
	return append(out, value...)
}

func filetime(t time.Time) uint64 {
	return uint64(t.UnixNano()/100) + 116444736000000000
}

func (s *ntlmState) challengeMessage() []byte {
	dns := strings.ToLower(s.domain) + ".local"
	var ts [8]byte
	binary.LittleEndian.PutUint64(ts[:], filetime(time.Now()))
	info := append(avPair(2, utf16le(s.domain)), avPair(1, utf16le(s.host))...)
	info = append(info, avPair(4, utf16le(dns))...)
	info = append(info, avPair(3, utf16le(strings.ToLower(s.host)+"."+dns))...)
	info = append(info, avPair(5, utf16le(dns))...)
	info = append(info, avPair(7, ts[:])...)
	info = append(info, avPair(0, nil)...)
	target := utf16le(s.domain)
	flags := uint32(0xe2898215) // unicode, request target, sign, seal, NTLM, always sign, target type domain, ESS, target info, version, 128, key exchange, 56
	if s.negotiateFlags&ntlmESS == 0 {
		flags &^= ntlmESS
	}
	const head = 56
	msg := append([]byte{}, ntlmSignature...)
	msg = binary.LittleEndian.AppendUint32(msg, 2)
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(target)))
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(target)))
	msg = binary.LittleEndian.AppendUint32(msg, head)
	msg = binary.LittleEndian.AppendUint32(msg, flags)
	msg = append(msg, s.challenge[:]...)
	msg = append(msg, make([]byte, 8)...)
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(info)))
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(info)))
	msg = binary.LittleEndian.AppendUint32(msg, uint32(head+len(target)))
	msg = append(msg, 10, 0) // Windows 10 and Server 2016 onwards
	msg = binary.LittleEndian.AppendUint16(msg, s.build)
	msg = append(msg, 0, 0, 0, 15) // NTLM revision 15
	msg = append(msg, target...)
	return append(msg, info...)
}

func osVersion(b []byte) string {
	if len(b) < 4 || b[0] == 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", b[0], b[1], binary.LittleEndian.Uint16(b[2:]))
}

func field(msg []byte, at int) []byte {
	if len(msg) < at+8 {
		return nil
	}
	n, off := int(binary.LittleEndian.Uint16(msg[at:])), int(binary.LittleEndian.Uint32(msg[at+4:]))
	if off < 0 || n < 0 || off+n > len(msg) {
		return nil
	}
	return msg[off : off+n]
}

func ntlmText(b []byte, unicode bool) string {
	if !unicode {
		return string(b)
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// authenticate reads an AUTHENTICATE message into a credential, and the parts
// of the client fingerprint it gives.
func (s *ntlmState) authenticate(msg []byte) (*wire.Credential, string) {
	if len(msg) < 64 {
		return nil, ""
	}
	flags := binary.LittleEndian.Uint32(msg[60:])
	unicode := flags&ntlmUnicode != 0
	lm, nt := field(msg, 12), field(msg, 20)
	c := protoCredential("ntlm", ntlmText(field(msg, 36), unicode), nil)
	c.Domain = printable([]byte(ntlmText(field(msg, 28), unicode)), usernameMax)
	c.Workstation = printable([]byte(ntlmText(field(msg, 44), unicode)), usernameMax)
	version := s.clientVersion
	if flags&ntlmVersion != 0 && len(msg) >= 72 {
		if v := osVersion(msg[64:72]); v != "" {
			version = v
		}
	}
	info := &wire.Ntlm{Flags: fmt.Sprintf("%08x", flags), OS: version}
	switch {
	case len(nt) == 0 && c.Username == "":
		info.Version = "anonymous"
	case len(nt) > 24:
		info.Version = "v2"
		if len(nt) <= responseMax {
			c.Challenge = &wire.Challenge{Scheme: "ntlmv2", Challenge: hex.EncodeToString(s.challenge[:]),
				Response: hex.EncodeToString(nt)}
		}
	case len(nt) == 24:
		info.Version = "v1"
		challenge := s.challenge[:]
		if flags&ntlmESS != 0 && len(lm) >= 8 {
			sum := md5.Sum(append(append([]byte{}, s.challenge[:]...), lm[:8]...)) // #nosec G401 -- NTLM's session security uses MD5
			challenge = sum[:8]
		}
		c.Challenge = &wire.Challenge{Scheme: "ntlmv1", Challenge: hex.EncodeToString(challenge),
			Response: hex.EncodeToString(nt)}
	default:
		info.Version = "lm"
	}
	c.Ntlm = info
	return c, fmt.Sprintf("ntlm:%08x:%08x:%s", s.negotiateFlags, flags, version)
}

// spnegoInit is a NegTokenInit offering NTLMSSP, which an SMB server puts in
// its NEGOTIATE response.
func spnegoInit() []byte {
	spnego := []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	return der(0x60, spnego, der(0xa0, der(0x30, der(0xa0, der(0x30, ntlmOID)))))
}

// spnegoChallenge wraps a CHALLENGE in a NegTokenResp (accept-incomplete).
func spnegoChallenge(challenge []byte) []byte {
	return der(0xa1, der(0x30, der(0xa0, []byte{0x0a, 0x01, 0x01}), der(0xa1, ntlmOID), der(0xa2, der(0x04, challenge))))
}

// spnegoReject is a NegTokenResp that rejects.
func spnegoReject() []byte {
	return der(0xa1, der(0x30, der(0xa0, []byte{0x0a, 0x01, 0x02})))
}

// wrapChallenge answers in the form the client asked in.
func (s *ntlmState) wrapChallenge(challenge []byte) []byte {
	if s.spnego {
		return spnegoChallenge(challenge)
	}
	return challenge
}

// ntlmExchange handles one security blob: a NEGOTIATE gets a CHALLENGE (to
// send back), an AUTHENTICATE gives the credential.
func (s *ntlmState) exchange(blob []byte) (reply []byte, cred *wire.Credential, fp string) {
	if !bytes.HasPrefix(blob, ntlmSignature) {
		s.spnego = true
	}
	if msg := ntlmMessage(blob, 1); msg != nil {
		return s.wrapChallenge(s.negotiate(msg)), nil, ""
	}
	if msg := ntlmMessage(blob, 3); msg != nil {
		cred, fp = s.authenticate(msg)
		return nil, cred, fp
	}
	return nil, nil, ""
}
