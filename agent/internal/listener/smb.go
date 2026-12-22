package listener

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The SMB decoy (MS-SMB2 over direct TCP, port 445): it negotiates a dialect,
// runs NTLM through SESSION_SETUP and refuses the sign-in with
// STATUS_LOGON_FAILURE. An SMB1-only client gets its dialects recorded.
// Windows sends the signed-in user's NTLM response to any server it is
// pointed at, so the response is never stored, only tested and fingerprinted.

const (
	smb2Negotiate    = 0x0000
	smb2SessionSetup = 0x0001

	statusMoreProcessing = 0xC0000016
	statusLogonFailure   = 0xC000006D
	statusNotSupported   = 0xC00000BB
)

var smb2Magic = []byte{0xfe, 'S', 'M', 'B'}

func readNetBIOS(cv *conv) ([]byte, error) {
	if err := cv.round(); err != nil {
		return nil, err
	}
	head, err := cv.read(4)
	if err != nil {
		return nil, err
	}
	n := int(head[1])<<16 | int(head[2])<<8 | int(head[3])
	return cv.read(n)
}

func writeNetBIOS(cv *conv, msg []byte) error {
	n := len(msg)
	return cv.write(append([]byte{0, byte(n >> 16), byte(n >> 8), byte(n)}, msg...))
}

func smb2Header(command uint16, status uint32, request []byte, session uint64) []byte {
	h := make([]byte, 64)
	copy(h, smb2Magic)
	binary.LittleEndian.PutUint16(h[4:], 64)
	binary.LittleEndian.PutUint32(h[8:], status)
	binary.LittleEndian.PutUint16(h[12:], command)
	binary.LittleEndian.PutUint16(h[14:], 1) // credits granted
	binary.LittleEndian.PutUint32(h[16:], 1) // SERVER_TO_REDIR
	if len(request) >= 64 {
		copy(h[24:32], request[24:32]) // message id
		copy(h[32:36], request[32:36]) // process id
	}
	binary.LittleEndian.PutUint64(h[40:], session)
	return h
}

var smbDialects = []uint16{0x0302, 0x0300, 0x0210, 0x0202}

func smb2NegotiateResponse(request []byte, dialect uint16, guid []byte) []byte {
	return smb2Negotiated(request, dialect, guid, 8<<20)
}

// smb2Negotiated is the NEGOTIATE response with the transaction, read and
// write sizes the decoy offers.
func smb2Negotiated(request []byte, dialect uint16, guid []byte, size uint32) []byte {
	security := spnegoInit()
	body := make([]byte, 64)
	binary.LittleEndian.PutUint16(body[0:], 65)
	binary.LittleEndian.PutUint16(body[2:], 1) // signing enabled
	binary.LittleEndian.PutUint16(body[4:], dialect)
	copy(body[8:24], guid)
	binary.LittleEndian.PutUint32(body[24:], 0x7f&^0x40) // DFS, leasing, large MTU, multi channel, persistent handles, directory leasing
	binary.LittleEndian.PutUint32(body[28:], size)
	binary.LittleEndian.PutUint32(body[32:], size)
	binary.LittleEndian.PutUint32(body[36:], size)
	binary.LittleEndian.PutUint64(body[40:], filetime(time.Now()))
	binary.LittleEndian.PutUint16(body[56:], 64+64)
	binary.LittleEndian.PutUint16(body[58:], uint16(len(security)))
	return append(append(smb2Header(smb2Negotiate, 0, request, 0), body...), security...)
}

func smb2SessionResponse(request []byte, status uint32, session uint64, blob []byte) []byte {
	return smb2Session(request, status, session, blob, 0)
}

func smb2Session(request []byte, status uint32, session uint64, blob []byte, flags uint16) []byte {
	body := make([]byte, 8)
	binary.LittleEndian.PutUint16(body[0:], 9)
	binary.LittleEndian.PutUint16(body[2:], flags)
	if len(blob) > 0 {
		binary.LittleEndian.PutUint16(body[4:], 64+8)
		binary.LittleEndian.PutUint16(body[6:], uint16(len(blob)))
	}
	return append(append(smb2Header(smb2SessionSetup, status, request, session), body...), blob...)
}

// smb1Dialects reads the dialect strings of an SMB1 NEGOTIATE.
func smb1Dialects(msg []byte) []string {
	if len(msg) < 35 || msg[4] != 0x72 {
		return nil
	}
	var out []string
	for _, part := range bytes.Split(msg[35:], []byte{0}) {
		if len(part) > 1 && part[0] == 0x02 {
			out = append(out, printable(part[1:], 32))
		}
	}
	return out
}

func serveSMB(cv *conv, h hit) *wire.Detail {
	ntlm := newNTLM(h.p.listener.Banner, cv.persona())
	// The server's GUID is made when it is installed and stays.
	guid, _ := hex.DecodeString(cv.persona().stream("smb/guid").hex(16))
	var session uint64
	var cred *wire.Credential
	var dialects, offered, ntlmFP string
	uploads := h.e.takesUploads()
	var shares *smbShares // set once a research session is accepted as a guest
	size := uint32(8 << 20)
	if uploads {
		cv.maxRound, size = smbUploadRounds, smbWriteMax
	}
	done := func() *wire.Detail {
		d := smbDetail(cv, cred, offered, dialects, ntlmFP)
		if shares != nil && d.Stream.Facts == nil {
			d.Stream.Facts = map[string]string{}
		}
		if shares != nil {
			shares.release()
			cv.uploads = shares.done
			var names []string
			for _, u := range shares.done {
				names = append(names, u.Share+`\`+u.Name)
			}
			if len(names) > 0 {
				d.Stream.Facts["uploads"] = printable([]byte(strings.Join(names, ", ")), textMax)
			}
			var trees []string
			for _, t := range shares.trees {
				trees = append(trees, t)
			}
			sort.Strings(trees)
			if len(trees) > 0 {
				d.Stream.Facts["shares"] = printable([]byte(strings.Join(trees, ",")), textMax)
			}
		}
		return d
	}
	for {
		msg, err := readNetBIOS(cv)
		if err != nil || len(msg) < 4 {
			break
		}
		if msg[0] == 0xff && string(msg[1:4]) == "SMB" { // SMB1
			names := smb1Dialects(msg)
			offered = strings.Join(names, ",")
			wants2 := false
			for _, d := range names {
				if strings.HasPrefix(d, "SMB 2.") {
					wants2 = true
				}
			}
			if !wants2 {
				break
			}
			if writeNetBIOS(cv, smb2Negotiated(nil, 0x02ff, guid, size)) != nil {
				break
			}
			continue
		}
		if !bytes.Equal(msg[:4], smb2Magic) || len(msg) < 64 {
			break
		}
		command := binary.LittleEndian.Uint16(msg[12:])
		body := msg[64:]
		switch command {
		case smb2Negotiate:
			if len(body) < 36 {
				return done()
			}
			count := int(binary.LittleEndian.Uint16(body[2:]))
			var list []string
			chosen := uint16(0)
			for i := 0; i < count && 36+2*i+2 <= len(body); i++ {
				d := binary.LittleEndian.Uint16(body[36+2*i:])
				list = append(list, fmt.Sprintf("%04x", d))
				for _, ours := range smbDialects {
					if d == ours && d > chosen && (!uploads || d <= 0x0210) {
						chosen = d
					}
				}
			}
			sort.Strings(list)
			dialects = strings.Join(list, ",")
			if chosen == 0 {
				writeNetBIOS(cv, append(smb2Header(smb2Negotiate, statusNotSupported, msg, 0), 9, 0, 0, 0, 0, 0, 0, 0, 0))
				return done()
			}
			if writeNetBIOS(cv, smb2Negotiated(msg, chosen, guid, size)) != nil {
				return done()
			}
		case smb2SessionSetup:
			if len(body) < 24 {
				return done()
			}
			off, n := int(binary.LittleEndian.Uint16(body[12:])), int(binary.LittleEndian.Uint16(body[14:]))
			if off < 64 || off-64+n > len(body) {
				return done()
			}
			reply, got, fp := ntlm.exchange(body[off-64 : off-64+n])
			if got != nil {
				cred, ntlmFP = got, fp
				if uploads {
					// Research: in as a guest, so the client's tools go on to a share.
					shares = newShares()
					if writeNetBIOS(cv, smb2Session(msg, 0, session, nil, sessionIsGuest)) != nil {
						return done()
					}
					continue
				}
				writeNetBIOS(cv, smb2SessionResponse(msg, statusLogonFailure, session, nil))
				return done()
			}
			if reply == nil {
				return done()
			}
			var id [8]byte
			rand.Read(id[:])
			session = binary.LittleEndian.Uint64(id[:]) | 1
			if writeNetBIOS(cv, smb2SessionResponse(msg, statusMoreProcessing, session, reply)) != nil {
				return done()
			}
		default:
			if shares == nil {
				return done()
			}
			if writeNetBIOS(cv, shares.handle(command, msg, session)) != nil {
				return done()
			}
		}
	}
	return done()
}

func smbDetail(cv *conv, cred *wire.Credential, smb1, dialects, ntlmFP string) *wire.Detail {
	tool := ""
	if dialects != "" || smb1 != "" {
		tool = fingerprint("smb", smb1, dialects, ntlmFP)
	}
	d := cv.detail(facts("smb1_dialects", smb1, "dialects", dialects), tool)
	d.Credential = cred
	return d
}
