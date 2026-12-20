package listener

import (
	"crypto/rand"
	"encoding/binary"
	"strings"
	"sync/atomic"
	"time"
)

// The SMB decoy's file service, for research capture only. After the NTLM
// exchange (whose response is tested and dropped as before) the session is
// accepted as a guest, which needs no signing, so attack tools (impacket,
// Samba's smbclient, worms) connect to a share and write files. Every file
// written and closed, up to UploadMax, is handed to the engine's upload sink
// with the connection's event id once the connection ends; the agent sends it
// to the manager as a payload. Nothing written is ever run or read back to
// anyone else, and nothing persists on the host: files live in memory for
// the connection only. Windows refuses guest sessions by default (insecure
// guest logons), so a Windows desktop gets no further than before.
//
// While uploads are possible the decoy offers SMB 2.1 at most: SMB 3 clients
// validate the negotiation over a signed channel a guest session cannot have.

const (
	smb2Logoff         = 0x0002
	smb2TreeConnect    = 0x0003
	smb2TreeDisconnect = 0x0004
	smb2Create         = 0x0005
	smb2Close          = 0x0006
	smb2Flush          = 0x0007
	smb2Read           = 0x0008
	smb2Write          = 0x0009
	smb2Ioctl          = 0x000B
	smb2Echo           = 0x000D
	smb2QueryDirectory = 0x000E
	smb2QueryInfo      = 0x0010
	smb2SetInfo        = 0x0011

	statusAccessDenied   = 0xC0000022
	statusNoMoreFiles    = 0x80000006
	statusNotFound       = 0xC0000034
	statusFileClosed     = 0xC0000128
	statusInvalidParam   = 0xC000000D
	statusDiskFull       = 0xC000007F
	statusEndOfFile      = 0xC0000011
	statusBadNetworkName = 0xC00000CC

	// UploadMax is the largest file kept; a write past it fails as a full disk.
	UploadMax = 10 << 20
	// uploadsHeld bounds the bytes all SMB decoys hold in memory at once.
	uploadsHeld = 64 << 20
	// smbFilesMax bounds the files one session may open.
	smbFilesMax = 32
	// smbWriteMax is the write size the decoy offers: one message, one credit.
	smbWriteMax = 60 << 10
	// smbUploadRounds is how many messages a research session may send.
	smbUploadRounds = 1024
	sessionIsGuest  = 0x0001
)

// held counts the bytes every SMB session holds in written files.
var held atomic.Int64

// Upload is a file a client wrote to the SMB decoy.
type Upload struct {
	Share string
	Name  string
	Data  []byte
}

type smbFile struct {
	name    string
	dir     bool
	data    []byte
	written bool
}

type smbShares struct {
	trees   map[uint32]string // tree id: share name
	files   map[[16]byte]*smbFile
	nextTID uint32
	done    []Upload
	names   []string
}

func newShares() *smbShares {
	return &smbShares{trees: map[uint32]string{}, files: map[[16]byte]*smbFile{}, nextTID: 1}
}

// release returns the bytes still held by open files.
func (s *smbShares) release() {
	for _, f := range s.files {
		held.Add(-int64(len(f.data)))
	}
	s.files = map[[16]byte]*smbFile{}
	for _, u := range s.done {
		held.Add(-int64(len(u.Data)))
	}
}

func treeID(msg []byte) uint32 { return binary.LittleEndian.Uint32(msg[36:40]) }

// reply is a response header for msg with its tree id, then body.
func reply(command uint16, status uint32, msg []byte, session uint64, tree uint32, body []byte) []byte {
	h := smb2Header(command, status, msg, session)
	binary.LittleEndian.PutUint32(h[36:], tree)
	if len(msg) >= 64 {
		credits := binary.LittleEndian.Uint16(msg[14:])
		binary.LittleEndian.PutUint16(h[14:], max(1, min(credits, 64)))
	}
	return append(h, body...)
}

// errorBody is an SMB2 ERROR response body.
var errorBody = []byte{9, 0, 0, 0, 0, 0, 0, 0, 0}

func sized(size uint16, n int) []byte {
	b := make([]byte, n)
	binary.LittleEndian.PutUint16(b, size)
	return b
}

// handle answers one command of an accepted session; the reply to send.
func (s *smbShares) handle(command uint16, msg []byte, session uint64) []byte {
	body := msg[64:]
	tree := treeID(msg)
	fail := func(status uint32) []byte { return reply(command, status, msg, session, tree, errorBody) }
	switch command {
	case smb2TreeConnect:
		if len(body) < 8 {
			return fail(statusInvalidParam)
		}
		off, n := int(binary.LittleEndian.Uint16(body[4:])), int(binary.LittleEndian.Uint16(body[6:]))
		if off < 64 || off-64+n > len(body) {
			return fail(statusInvalidParam)
		}
		path := ntlmText(body[off-64:off-64+n], true)
		share := path[strings.LastIndex(path, `\`)+1:]
		if share == "" || len(s.trees) >= 8 {
			return fail(statusBadNetworkName)
		}
		tid := s.nextTID
		s.nextTID++
		s.trees[tid] = printable([]byte(share), 80)
		out := sized(16, 16)
		out[2] = 0x01 // disk
		if strings.EqualFold(share, "IPC$") {
			out[2] = 0x02 // pipe
		}
		binary.LittleEndian.PutUint32(out[12:], 0x001f01ff) // full access
		return reply(command, 0, msg, session, tid, out)
	case smb2TreeDisconnect, smb2Logoff, smb2Echo, smb2Flush:
		if command == smb2TreeDisconnect {
			delete(s.trees, tree)
		}
		return reply(command, 0, msg, session, tree, sized(4, 4))
	case smb2Create:
		return s.create(msg, session, tree)
	case smb2Write:
		return s.write(msg, session, tree)
	case smb2Read:
		return s.read(msg, session, tree)
	case smb2Close:
		if len(body) < 24 {
			return fail(statusInvalidParam)
		}
		var id [16]byte
		copy(id[:], body[8:24])
		f := s.files[id]
		if f == nil {
			return fail(statusFileClosed)
		}
		delete(s.files, id)
		if f.written && !f.dir {
			s.done = append(s.done, Upload{Share: s.trees[tree], Name: f.name, Data: f.data})
		} else {
			held.Add(-int64(len(f.data)))
		}
		return reply(command, 0, msg, session, tree, sized(60, 60))
	case smb2QueryDirectory:
		return fail(statusNoMoreFiles)
	case smb2QueryInfo:
		return s.queryInfo(msg, session, tree)
	case smb2SetInfo:
		if len(body) >= 32 && body[2] == 1 && body[3] == 20 { // FileEndOfFileInformation
			var id [16]byte
			copy(id[:], body[16:32])
			off := int(binary.LittleEndian.Uint16(body[8:]))
			if f := s.files[id]; f != nil && off >= 64 && off-64+8 <= len(body) {
				size := int64(binary.LittleEndian.Uint64(body[off-64:]))
				if size < 0 || size > UploadMax || !s.resize(f, int(size)) {
					return fail(statusDiskFull)
				}
				f.written = true
			}
		}
		return reply(command, 0, msg, session, tree, sized(2, 2))
	default: // IOCTL and the rest
		return fail(statusNotSupported)
	}
}

// resize grows or shrinks a file's buffer within the held budget.
func (s *smbShares) resize(f *smbFile, size int) bool {
	grow := int64(size - len(f.data))
	if grow > 0 && held.Add(grow) > uploadsHeld {
		held.Add(-grow)
		return false
	}
	if grow < 0 {
		held.Add(grow)
		f.data = f.data[:size]
		return true
	}
	f.data = append(f.data, make([]byte, grow)...)
	return true
}

func (s *smbShares) create(msg []byte, session uint64, tree uint32) []byte {
	body := msg[64:]
	fail := func(status uint32) []byte { return reply(smb2Create, status, msg, session, tree, errorBody) }
	share, ok := s.trees[tree]
	if !ok || len(body) < 56 {
		return fail(statusInvalidParam)
	}
	if strings.EqualFold(share, "IPC$") {
		return fail(statusAccessDenied) // No named pipes: no share listing, no remote calls.
	}
	disposition := binary.LittleEndian.Uint32(body[36:])
	options := binary.LittleEndian.Uint32(body[40:])
	off, n := int(binary.LittleEndian.Uint16(body[44:])), int(binary.LittleEndian.Uint16(body[46:]))
	name := ""
	if n > 0 {
		if off < 64 || off-64+n > len(body) {
			return fail(statusInvalidParam)
		}
		name = printable([]byte(ntlmText(body[off-64:off-64+n], true)), 200)
	}
	if len(s.files) >= smbFilesMax {
		return fail(statusAccessDenied)
	}
	dir := name == "" || options&0x1 != 0 // FILE_DIRECTORY_FILE
	action := uint32(1)                   // FILE_OPENED
	if !dir {
		existing := false
		for _, u := range s.done {
			existing = existing || strings.EqualFold(u.Name, name)
		}
		switch disposition {
		case 1: // FILE_OPEN: only a file this session wrote.
			if !existing {
				return fail(statusNotFound)
			}
		default:
			action = 2 // FILE_CREATED
		}
	}
	var id [16]byte
	rand.Read(id[:])
	s.files[id] = &smbFile{name: name, dir: dir}
	out := sized(89, 89)
	binary.LittleEndian.PutUint32(out[4:], action)
	now := filetime(time.Now())
	for _, at := range []int{8, 16, 24, 32} {
		binary.LittleEndian.PutUint64(out[at:], now)
	}
	attrs := uint32(0x20) // archive
	if dir {
		attrs = 0x10
	}
	binary.LittleEndian.PutUint32(out[56:], attrs)
	copy(out[64:80], id[:])
	return reply(smb2Create, 0, msg, session, tree, out)
}

func (s *smbShares) write(msg []byte, session uint64, tree uint32) []byte {
	body := msg[64:]
	fail := func(status uint32) []byte { return reply(smb2Write, status, msg, session, tree, errorBody) }
	if len(body) < 48 {
		return fail(statusInvalidParam)
	}
	dataOff, n := int(binary.LittleEndian.Uint16(body[2:])), int(binary.LittleEndian.Uint32(body[4:]))
	offset := binary.LittleEndian.Uint64(body[8:])
	var id [16]byte
	copy(id[:], body[16:32])
	f := s.files[id]
	if f == nil || f.dir {
		return fail(statusFileClosed)
	}
	if dataOff < 64 || n < 0 || dataOff-64+n > len(body) {
		return fail(statusInvalidParam)
	}
	if offset > UploadMax || int(offset)+n > UploadMax {
		return fail(statusDiskFull)
	}
	end := int(offset) + n
	if end > len(f.data) && !s.resize(f, end) {
		return fail(statusDiskFull)
	}
	copy(f.data[offset:], body[dataOff-64:dataOff-64+n])
	f.written = true
	out := sized(17, 17)
	binary.LittleEndian.PutUint32(out[4:], uint32(n))
	return reply(smb2Write, 0, msg, session, tree, out)
}

func (s *smbShares) read(msg []byte, session uint64, tree uint32) []byte {
	body := msg[64:]
	fail := func(status uint32) []byte { return reply(smb2Read, status, msg, session, tree, errorBody) }
	if len(body) < 48 {
		return fail(statusInvalidParam)
	}
	length := int(binary.LittleEndian.Uint32(body[4:]))
	offset := binary.LittleEndian.Uint64(body[8:])
	var id [16]byte
	copy(id[:], body[16:32])
	f := s.files[id]
	if f == nil || f.dir {
		return fail(statusFileClosed)
	}
	if offset >= uint64(len(f.data)) {
		return fail(statusEndOfFile)
	}
	chunk := f.data[offset:min(len(f.data), int(offset)+min(length, smbWriteMax))]
	out := sized(17, 16)
	out[2] = 64 + 16
	binary.LittleEndian.PutUint32(out[4:], uint32(len(chunk)))
	return reply(smb2Read, 0, msg, session, tree, append(out, chunk...))
}

func (s *smbShares) queryInfo(msg []byte, session uint64, tree uint32) []byte {
	body := msg[64:]
	fail := func(status uint32) []byte { return reply(smb2QueryInfo, status, msg, session, tree, errorBody) }
	if len(body) < 40 {
		return fail(statusInvalidParam)
	}
	infoType, class := body[2], body[3]
	var id [16]byte
	copy(id[:], body[24:40])
	f := s.files[id]
	if f == nil {
		return fail(statusFileClosed)
	}
	now := filetime(time.Now())
	size := uint64(len(f.data))
	attrs := uint32(0x20)
	if f.dir {
		attrs = 0x10
	}
	var info []byte
	switch {
	case infoType == 1 && class == 4: // FileBasicInformation
		info = make([]byte, 40)
		for _, at := range []int{0, 8, 16, 24} {
			binary.LittleEndian.PutUint64(info[at:], now)
		}
		binary.LittleEndian.PutUint32(info[32:], attrs)
	case infoType == 1 && class == 5: // FileStandardInformation
		info = make([]byte, 24)
		binary.LittleEndian.PutUint64(info[0:], size)
		binary.LittleEndian.PutUint64(info[8:], size)
		binary.LittleEndian.PutUint32(info[16:], 1)
		if f.dir {
			info[21] = 1
		}
	case infoType == 1 && class == 34: // FileNetworkOpenInformation
		info = make([]byte, 56)
		for _, at := range []int{0, 8, 16, 24} {
			binary.LittleEndian.PutUint64(info[at:], now)
		}
		binary.LittleEndian.PutUint64(info[32:], size)
		binary.LittleEndian.PutUint64(info[40:], size)
		binary.LittleEndian.PutUint32(info[48:], attrs)
	case infoType == 2 && class == 5: // FileFsAttributeInformation
		name := utf16le("NTFS")
		info = make([]byte, 12)
		binary.LittleEndian.PutUint32(info[0:], 0x0002000f)
		binary.LittleEndian.PutUint32(info[4:], 255)
		binary.LittleEndian.PutUint32(info[8:], uint32(len(name)))
		info = append(info, name...)
	case infoType == 2 && (class == 3 || class == 7): // FileFsSize, FileFsFullSize
		info = make([]byte, 24)
		if class == 7 {
			info = make([]byte, 32)
		}
		binary.LittleEndian.PutUint64(info[0:], 122_070_016)
		binary.LittleEndian.PutUint64(info[8:], 61_035_008)
		if class == 7 {
			binary.LittleEndian.PutUint64(info[16:], 61_035_008)
			binary.LittleEndian.PutUint32(info[24:], 8)
			binary.LittleEndian.PutUint32(info[28:], 512)
		} else {
			binary.LittleEndian.PutUint32(info[16:], 8)
			binary.LittleEndian.PutUint32(info[20:], 512)
		}
	default:
		return fail(statusNotSupported)
	}
	out := sized(9, 8)
	binary.LittleEndian.PutUint16(out[2:], 64+8)
	binary.LittleEndian.PutUint32(out[4:], uint32(len(info)))
	return reply(smb2QueryInfo, 0, msg, session, tree, append(out, info...))
}
