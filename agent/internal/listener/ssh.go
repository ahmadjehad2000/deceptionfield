package listener

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- HASSH is defined with it
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- hmac-sha1, which old clients offer
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The SSH decoy: an OpenSSH server that lets nobody in but whoever comes with
// a planted password (trail.go), and that into a shell that runs nothing. It speaks the
// transport (RFC 4253) far enough to read the user names, passwords and public
// keys a client tries, answers each as sshd answers a wrong one, and hangs up
// after sshd's six. Without research capture nobody gets further. To record
// whoever guesses a password is Cowrie's work (docs/research.md).
//
// It offers only what it can do. Recent OpenSSH releases also offer a
// post-quantum exchange, the ChaCha20 cipher and UMAC, which the standard
// library lacks: a specialist who compares lists sees an sshd whose
// administrator removed them (docs/protocol-decoys.md).

const (
	sshLife     = 120 * time.Second // sshd's LoginGraceTime
	sshTries    = 6                 // its MaxAuthTries
	sshPacket   = 35000             // the largest packet RFC 4253 asks for
	sshMessages = 128               // messages read before giving up on a client
	sshKeysKept = 3                 // public keys named in the event
)

// Message numbers.
const (
	sshDisconnect     = 1
	sshIgnore         = 2
	sshUnimplemented  = 3
	sshDebug          = 4
	sshServiceRequest = 5
	sshServiceAccept  = 6
	sshExtInfo        = 7
	sshKexInit        = 20
	sshNewKeys        = 21
	sshKexDHInit      = 30
	sshKexDHReply     = 31
	sshAuthRequest    = 50
	sshAuthFailure    = 51
)

var errSSH = errors.New("not a conversation sshd would go on with")

// sshFailWait is how long a wrong password takes, as PAM's delay makes it.
// Tests set it to zero.
var sshFailWait = [2]time.Duration{1600 * time.Millisecond, 2400 * time.Millisecond}

// --- what is offered ---------------------------------------------------------

type sshKex struct {
	hash  func() hash.Hash
	curve ecdh.Curve // nil for a prime group
	prime *big.Int
}

var sshKexes = map[string]sshKex{
	"curve25519-sha256":             {hash: sha256.New, curve: ecdh.X25519()},
	"curve25519-sha256@libssh.org":  {hash: sha256.New, curve: ecdh.X25519()},
	"ecdh-sha2-nistp256":            {hash: sha256.New, curve: ecdh.P256()},
	"ecdh-sha2-nistp384":            {hash: sha512.New384, curve: ecdh.P384()},
	"ecdh-sha2-nistp521":            {hash: sha512.New, curve: ecdh.P521()},
	"diffie-hellman-group16-sha512": {hash: sha512.New, prime: sshGroup16},
	"diffie-hellman-group14-sha256": {hash: sha256.New, prime: sshGroup14},
}

type sshCipher struct {
	key int
	gcm bool
}

var sshCiphers = map[string]sshCipher{
	"aes128-ctr": {key: 16}, "aes192-ctr": {key: 24}, "aes256-ctr": {key: 32},
	"aes128-gcm@openssh.com": {key: 16, gcm: true}, "aes256-gcm@openssh.com": {key: 32, gcm: true},
}

type sshMAC struct {
	hash func() hash.Hash
	size int
	etm  bool
}

var sshMACs = map[string]sshMAC{
	"hmac-sha2-256-etm@openssh.com": {sha256.New, 32, true}, "hmac-sha2-512-etm@openssh.com": {sha512.New, 64, true},
	"hmac-sha1-etm@openssh.com": {sha1.New, 20, true},
	"hmac-sha2-256":             {sha256.New, 32, false}, "hmac-sha2-512": {sha512.New, 64, false}, "hmac-sha1": {sha1.New, 20, false},
}

// sshOffer is the server's lists, in the order its distribution has them. The
// key exchange marks strict mode (CVE-2023-48795), which the claimed releases
// have. zlib@openssh.com starts after signing in, so it is never used here.
type sshOffer struct{ kex, hostKeys, ciphers, macs, compression []string }

const sshStrictServer, sshStrictClient = "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com"

func sshOfferOf(p *Persona) sshOffer {
	o := sshOffer{
		kex: []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
			"ecdh-sha2-nistp521", "diffie-hellman-group16-sha512", "diffie-hellman-group14-sha256", sshStrictServer},
		hostKeys:    []string{"rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"},
		ciphers:     []string{"aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"},
		macs:        []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"},
		compression: []string{"none", "zlib@openssh.com"},
	}
	if p.OSID == "rocky" { // Red Hat's system-wide crypto policy.
		o.kex[5], o.kex[6] = o.kex[6], o.kex[5]
		o.ciphers = []string{"aes256-gcm@openssh.com", "aes256-ctr", "aes128-gcm@openssh.com", "aes128-ctr"}
		o.macs = []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha1-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha1", "hmac-sha2-512"}
	}
	return o
}

// sshMethods is what sshd names after a refused sign-in.
func sshMethods(p *Persona) string {
	if p.OSID == "rocky" {
		return "publickey,gssapi-keyex,gssapi-with-mic,password"
	}
	return "publickey,password"
}

// --- the wire format (RFC 4251) ----------------------------------------------

func sshString(out []byte, s []byte) []byte {
	return append(binary.BigEndian.AppendUint32(out, uint32(len(s))), s...)
}

// sshInt is an mpint of an unsigned number.
func sshInt(out []byte, n []byte) []byte {
	for len(n) > 0 && n[0] == 0 {
		n = n[1:]
	}
	if len(n) > 0 && n[0]&0x80 != 0 {
		n = append([]byte{0}, n...)
	}
	return sshString(out, n)
}

// sshReader takes fields off a message; ok turns false at the first that is
// not there, and stays so.
type sshReader struct {
	b  []byte
	ok bool
}

func (r *sshReader) take(n int) []byte {
	if !r.ok || n < 0 || n > len(r.b) {
		r.ok = false
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *sshReader) str() []byte {
	if n := r.take(4); n != nil {
		if size := binary.BigEndian.Uint32(n); uint64(size) <= uint64(len(r.b)) {
			return r.take(int(size))
		}
	}
	r.ok = false
	return nil
}

func (r *sshReader) flag() bool {
	b := r.take(1)
	return b != nil && b[0] != 0
}

// --- packets -----------------------------------------------------------------

// sshHalf is one direction of the transport: in clear until its keys are set.
type sshHalf struct {
	seq   uint32
	ctr   cipher.Stream
	mac   hash.Hash
	size  int // of the MAC
	etm   bool
	aead  cipher.AEAD
	nonce []byte
}

func (s *sshHalf) sum(parts ...[]byte) []byte {
	s.mac.Reset()
	s.mac.Write(binary.BigEndian.AppendUint32(nil, s.seq))
	for _, p := range parts {
		s.mac.Write(p)
	}
	return s.mac.Sum(nil)[:s.size]
}

// step moves GCM's nonce on, as RFC 5647 counts.
func (s *sshHalf) step() {
	n := s.nonce[4:]
	binary.BigEndian.PutUint64(n, binary.BigEndian.Uint64(n)+1)
}

type sshConn struct {
	cv      *conv
	in, out sshHalf
	session []byte // the first exchange hash
	read    int
	failed  int // sign-ins refused, as sshd counts them
}

// next reads one packet's payload.
func (s *sshConn) next() ([]byte, error) {
	if s.read++; s.read > sshMessages {
		return nil, errLimit
	}
	h := &s.in
	block := 8
	if h.ctr != nil || h.aead != nil {
		block = aes.BlockSize
	}
	first := 4
	if h.ctr != nil && !h.etm {
		first = block // The length is encrypted with the rest of its block.
	}
	head, err := s.cv.read(first)
	if err != nil {
		return nil, err
	}
	if first == block && h.ctr != nil && !h.etm {
		h.ctr.XORKeyStream(head, head)
	}
	size := int(binary.BigEndian.Uint32(head))
	aligned := size + 4
	if h.etm || h.aead != nil {
		aligned = size
	}
	if size < 5 || size > sshPacket || aligned%block != 0 {
		return nil, errSSH
	}
	tag := h.size
	if h.aead != nil {
		tag = h.aead.Overhead()
	}
	rest, err := s.cv.read(size + 4 - first + tag)
	if err != nil {
		return nil, err
	}
	var body []byte
	switch {
	case h.aead != nil:
		if body, err = h.aead.Open(nil, h.nonce, rest, head); err != nil {
			return nil, errSSH
		}
		h.step()
	case h.ctr != nil && h.etm:
		body = rest[:size]
		if subtle.ConstantTimeCompare(h.sum(head, body), rest[size:]) != 1 {
			return nil, errSSH
		}
		h.ctr.XORKeyStream(body, body)
	case h.ctr != nil:
		body = rest[:len(rest)-tag]
		h.ctr.XORKeyStream(body, body)
		if subtle.ConstantTimeCompare(h.sum(head, body), rest[len(rest)-tag:]) != 1 {
			return nil, errSSH
		}
		body = append(head[4:], body...)
	default:
		body = rest
	}
	h.seq++
	pad := int(body[0])
	if pad < 4 || pad+1 >= len(body) {
		return nil, errSSH
	}
	return body[1 : len(body)-pad], nil
}

// send writes one packet.
func (s *sshConn) send(payload []byte) error {
	h := &s.out
	block := 8
	if h.ctr != nil || h.aead != nil {
		block = aes.BlockSize
	}
	counted := 5 + len(payload)
	if h.etm || h.aead != nil {
		counted -= 4 // The length is outside what is padded.
	}
	pad := block - counted%block
	if pad < 4 {
		pad += block
	}
	packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	packet = append(append(packet, byte(pad)), payload...)
	filler := make([]byte, pad)
	rand.Read(filler)
	packet = append(packet, filler...)
	switch {
	case h.aead != nil:
		packet = h.aead.Seal(packet[:4:4], h.nonce, packet[4:], packet[:4])
		h.step()
	case h.ctr != nil && h.etm:
		h.ctr.XORKeyStream(packet[4:], packet[4:])
		packet = append(packet, h.sum(packet)...)
	case h.ctr != nil:
		sum := h.sum(packet)
		h.ctr.XORKeyStream(packet, packet)
		packet = append(packet, sum...)
	}
	h.seq++
	return s.cv.write(packet)
}

// --- host keys ----------------------------------------------------------------

// sshHostKey is the persona's host key for a signature algorithm, with its
// public blob. sshd makes one of each kind when it is installed.
func sshHostKey(algorithm string, p *Persona) (crypto.Signer, []byte, error) {
	kind := algorithm
	if strings.HasPrefix(algorithm, "rsa-") {
		kind = "ssh-rsa"
	}
	k, err := keep(p.owner("ssh|"+kind), func() ([][]byte, crypto.Signer, error) {
		switch kind {
		case "ssh-ed25519":
			_, key, err := ed25519.GenerateKey(rand.Reader)
			return nil, key, err
		case "ecdsa-sha2-nistp256":
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			return nil, key, err
		default:
			key, err := rsa.GenerateKey(rand.Reader, 3072)
			return nil, key, err
		}
	})
	if err != nil {
		return nil, nil, err
	}
	blob := sshString(nil, []byte(kind))
	switch pub := k.key.Public().(type) {
	case ed25519.PublicKey:
		blob = sshString(blob, pub)
	case *ecdsa.PublicKey:
		point, err := pub.ECDH()
		if err != nil {
			return nil, nil, err
		}
		blob = sshString(sshString(blob, []byte("nistp256")), point.Bytes())
	case *rsa.PublicKey:
		blob = sshInt(sshInt(blob, big.NewInt(int64(pub.E)).Bytes()), pub.N.Bytes())
	}
	return k.key, blob, nil
}

func sshSign(algorithm string, key crypto.Signer, data []byte) ([]byte, error) {
	out := sshString(nil, []byte(algorithm))
	switch k := key.(type) {
	case ed25519.PrivateKey:
		return sshString(out, ed25519.Sign(k, data)), nil
	case *ecdsa.PrivateKey:
		sum := sha256.Sum256(data)
		r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
		if err != nil {
			return nil, err
		}
		return sshString(out, sshInt(sshInt(nil, r.Bytes()), s.Bytes())), nil
	case *rsa.PrivateKey:
		with, sum := crypto.SHA256, sha256.Sum256(data)
		digest := sum[:]
		if algorithm == "rsa-sha2-512" {
			long := sha512.Sum512(data)
			with, digest = crypto.SHA512, long[:]
		}
		sig, err := rsa.SignPKCS1v15(rand.Reader, k, with, digest)
		return sshString(out, sig), err
	}
	return nil, errSSH
}

// warmSSH makes the host keys before the first client asks: an RSA key takes
// long enough that the first answer would be late.
func warmSSH(p *Persona) {
	for _, algorithm := range []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"} {
		sshHostKey(algorithm, p)
	}
}

// --- key exchange -------------------------------------------------------------

func sshPick(client, server []string) (string, bool) {
	for _, name := range client {
		if slices.Contains(server, name) && name != sshStrictServer {
			return name, true
		}
	}
	return "", false
}

type sshChoice struct {
	kex, hostKey        string
	cipherIn, cipherOut string
	macIn, macOut       string
	strict, extInfo     bool
	skip                bool // the client's guessed packet is to be dropped
	hassh               string
}

// sshAgree reads the client's KEXINIT and picks from the lists.
func sshAgree(payload []byte, o sshOffer) (sshChoice, bool) {
	var c sshChoice
	r := &sshReader{b: payload, ok: true}
	r.take(17) // the message number and the cookie
	var raw [10]string
	var lists [10][]string
	for i := range raw {
		raw[i] = string(r.str())
		lists[i] = strings.Split(raw[i], ",")
	}
	guessed := r.flag()
	if !r.ok {
		return c, false
	}
	sum := md5.Sum([]byte(raw[0] + ";" + raw[2] + ";" + raw[4] + ";" + raw[6])) // #nosec G401 -- HASSH
	c.hassh = hex.EncodeToString(sum[:])
	c.strict, c.extInfo = slices.Contains(lists[0], sshStrictClient), slices.Contains(lists[0], "ext-info-c")
	ok := true
	pick := func(client, server []string) string {
		name, found := sshPick(client, server)
		ok = ok && found
		return name
	}
	c.kex, c.hostKey = pick(lists[0], o.kex), pick(lists[1], o.hostKeys)
	c.cipherIn, c.cipherOut = pick(lists[2], o.ciphers), pick(lists[3], o.ciphers)
	c.macIn, c.macOut = "", ""
	if !sshCiphers[c.cipherIn].gcm {
		c.macIn = pick(lists[4], o.macs)
	}
	if !sshCiphers[c.cipherOut].gcm {
		c.macOut = pick(lists[5], o.macs)
	}
	pick(lists[6], o.compression)
	pick(lists[7], o.compression)
	c.skip = guessed && (lists[0][0] != o.kex[0] || lists[1][0] != o.hostKeys[0])
	return c, ok
}

func sshInit(o sshOffer) []byte {
	out := make([]byte, 17)
	out[0] = sshKexInit
	rand.Read(out[1:])
	for _, list := range [][]string{o.kex, o.hostKeys, o.ciphers, o.ciphers, o.macs, o.macs, o.compression, o.compression, nil, nil} {
		out = sshString(out, []byte(strings.Join(list, ",")))
	}
	return append(out, 0, 0, 0, 0, 0)
}

// sshSecret answers the client's public value: the server's own and what they
// share, each as it goes in the exchange hash.
func sshSecret(k sshKex, client []byte) (server, shared []byte, ok bool) {
	if k.curve != nil {
		peer, err := k.curve.NewPublicKey(client)
		if err != nil {
			return nil, nil, false
		}
		own, err := k.curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, false
		}
		secret, err := own.ECDH(peer)
		return own.PublicKey().Bytes(), secret, err == nil
	}
	e := new(big.Int).SetBytes(client)
	if e.Cmp(big.NewInt(1)) <= 0 || e.Cmp(new(big.Int).Sub(k.prime, big.NewInt(1))) >= 0 || len(client) > 0 && client[0]&0x80 != 0 {
		return nil, nil, false
	}
	secret := make([]byte, 64)
	rand.Read(secret)
	y := new(big.Int).SetBytes(secret)
	f := new(big.Int).Exp(big.NewInt(2), y, k.prime)
	return f.Bytes(), new(big.Int).Exp(e, y, k.prime).Bytes(), true
}

// exchange runs one key exchange and sets both directions' keys.
func (s *sshConn) exchange(clientID, serverID string, p *Persona) (sshChoice, error) {
	offer := sshOfferOf(p)
	mine := sshInit(offer)
	if err := s.send(mine); err != nil {
		return sshChoice{}, err
	}
	theirs, err := s.next()
	if err != nil {
		return sshChoice{}, err
	}
	if theirs[0] != sshKexInit {
		return sshChoice{}, errSSH
	}
	theirs = slices.Clone(theirs)
	c, ok := sshAgree(theirs, offer)
	if !ok {
		return c, errSSH
	}
	if c.skip {
		if _, err := s.next(); err != nil {
			return c, err
		}
	}
	message, err := s.next()
	for ; err == nil && !c.strict && (message[0] == sshIgnore || message[0] == sshDebug); message, err = s.next() {
	}
	if err != nil {
		return c, err
	}
	r := &sshReader{b: message[1:], ok: true}
	public := r.str()
	if message[0] != sshKexDHInit || !r.ok {
		return c, errSSH
	}
	kex := sshKexes[c.kex]
	server, shared, ok := sshSecret(kex, public)
	if !ok {
		return c, errSSH
	}
	key, blob, err := sshHostKey(c.hostKey, p)
	if err != nil {
		return c, err
	}
	h := kex.hash()
	var text []byte
	for _, part := range [][]byte{[]byte(clientID), []byte(serverID), theirs, mine, blob} {
		text = sshString(text, part)
	}
	point := func(out, b []byte) []byte {
		if kex.curve != nil {
			return sshString(out, b)
		}
		return sshInt(out, b)
	}
	text = point(point(text, public), server)
	secret := sshInt(nil, shared)
	h.Write(append(text, secret...))
	digest := h.Sum(nil)
	if s.session == nil {
		s.session = digest
	}
	signature, err := sshSign(c.hostKey, key, digest)
	if err != nil {
		return c, err
	}
	if err := s.send(sshString(point(sshString([]byte{sshKexDHReply}, blob), server), signature)); err != nil {
		return c, err
	}
	if err := s.send([]byte{sshNewKeys}); err != nil {
		return c, err
	}
	derive := func(letter byte, n int) []byte {
		h := kex.hash()
		h.Write(secret)
		h.Write(digest)
		h.Write([]byte{letter})
		h.Write(s.session)
		out := h.Sum(nil)
		for len(out) < n {
			h.Reset()
			h.Write(secret)
			h.Write(digest)
			h.Write(out)
			out = h.Sum(out)
		}
		return out[:n]
	}
	half := func(seq uint32, name, mac string, iv, enc, integrity byte) (sshHalf, error) {
		out := sshHalf{seq: seq}
		if c.strict {
			out.seq = 0
		}
		spec := sshCiphers[name]
		block, err := aes.NewCipher(derive(enc, spec.key))
		if err != nil {
			return out, err
		}
		if spec.gcm {
			out.nonce = derive(iv, 12)
			out.aead, err = cipher.NewGCM(block)
			return out, err
		}
		out.ctr = cipher.NewCTR(block, derive(iv, aes.BlockSize))
		m := sshMACs[mac]
		out.mac, out.size, out.etm = hmac.New(m.hash, derive(integrity, m.size)), m.size, m.etm
		return out, nil
	}
	if s.out, err = half(s.out.seq, c.cipherOut, c.macOut, 'B', 'D', 'F'); err != nil {
		return c, err
	}
	message, err = s.next()
	if err != nil {
		return c, err
	}
	if len(message) != 1 || message[0] != sshNewKeys {
		return c, errSSH
	}
	s.in, err = half(s.in.seq, c.cipherIn, c.macIn, 'A', 'C', 'E')
	return c, err
}

// --- the conversation -----------------------------------------------------------

// sshVersion is the decoy's identification line.
func sshVersion(banner string, p *Persona) string {
	banner = strings.TrimRight(banner, "\r\n")
	if strings.HasPrefix(banner, "SSH-2.0-") {
		return banner
	}
	return "SSH-2.0-" + p.SSH
}

func serveSSH(cv *conv, h hit) *wire.Detail {
	p := cv.persona()
	cv.c.SetDeadline(cv.start.Add(sshLife))
	var client string
	var c sshChoice
	var cred *wire.Credential
	var keys []string
	var kept session // behind a planted password (sshshell.go)
	tries := 0
	detail := func() *wire.Detail {
		fp := ""
		if c.hassh != "" {
			fp = fingerprint("ssh", c.hassh) // As Cowrie's, so one client is one in campaigns.
		}
		count := ""
		if tries > 0 {
			count = strconv.Itoa(tries)
		}
		d := cv.detail(facts("client", client, "hassh", c.hassh, "tries", count, "keys", strings.Join(keys, " ")), fp)
		for i, more := 0, cv.typed.facts(); d.Stream.Facts != nil && i+1 < len(more); i += 2 {
			d.Stream.Facts[more[i]] = more[i+1]
		}
		d.Credential, d.Session = cred, kept.wire()
		return d
	}
	server := sshVersion(h.p.listener.Banner, p)
	if cv.write([]byte(server+"\r\n")) != nil {
		return detail()
	}
	line, err := cv.line(255)
	if err != nil {
		return detail()
	}
	if !strings.HasPrefix(line, "SSH-") {
		cv.write([]byte("Invalid SSH identification string.\r\n"))
		return detail()
	}
	client = line
	if !strings.HasPrefix(line, "SSH-2.0-") && !strings.HasPrefix(line, "SSH-1.99-") {
		cv.write([]byte("Protocol major versions differ.\r\n"))
		return detail()
	}
	s := &sshConn{cv: cv}
	if c, err = s.exchange(line, server, p); err != nil {
		return detail()
	}
	if c.extInfo {
		s.send(sshString(sshString(append([]byte{sshExtInfo}, 0, 0, 0, 1), []byte("server-sig-algs")),
			[]byte("ssh-ed25519,sk-ssh-ed25519@openssh.com,ssh-rsa,rsa-sha2-256,rsa-sha2-512,ssh-dss,ecdsa-sha2-nistp256,"+
				"ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ecdsa-sha2-nistp256@openssh.com,webauthn-sk-ecdsa-sha2-nistp256@openssh.com")))
	}
	hangUp := func(code uint32, why string) {
		s.send(sshString(sshString(binary.BigEndian.AppendUint32([]byte{sshDisconnect}, code), []byte(why)), nil))
	}
	service, user, first := false, "", true
	for {
		m, err := s.next()
		if err != nil {
			return detail()
		}
		r := &sshReader{b: m[1:], ok: true}
		switch m[0] {
		case sshIgnore, sshDebug, sshExtInfo, sshUnimplemented:
			continue
		case sshDisconnect:
			return detail()
		case sshServiceRequest:
			name := string(r.str())
			if name != "ssh-userauth" || service {
				hangUp(7, "bad service request "+printable([]byte(name), 64)) // sshd's own words
				return detail()
			}
			service = true
			if s.send(sshString([]byte{sshServiceAccept}, []byte(name))) != nil {
				return detail()
			}
			continue
		case sshAuthRequest:
			if !service {
				return detail()
			}
		default:
			if s.send(binary.BigEndian.AppendUint32([]byte{sshUnimplemented}, s.in.seq-1)) != nil {
				return detail()
			}
			continue
		}
		name, wanted, method := string(r.str()), string(r.str()), string(r.str())
		if !r.ok {
			return detail()
		}
		if first {
			user = name
		} else if name != user {
			hangUp(2, "Change of username or service not allowed: ("+printable([]byte(user), 64)+",ssh-connection) -> ("+
				printable([]byte(name), 64)+","+printable([]byte(wanted), 64)+")")
			return detail()
		}
		counted := !first || method != "none"
		first = false
		switch method {
		case "password":
			r.flag() // a change of password asks for the old one all the same
			password := r.str()
			if !r.ok {
				return detail()
			}
			if tries > 0 { // Each one tried is an event; the last is the connection's own.
				h.emitAt(time.Now(), nil, "connect", "accepted", detail())
			}
			tries++
			cred = protoCredential("ssh", user, password)
			if cv.research && h.planted(user, string(password)) {
				h.arrived(user, string(password), detail)
				kept.loggedIn = true
				if s.send([]byte{sshAuthSuccess}) == nil {
					s.serveShell(h, h.visitor(), &kept, user)
				}
				return detail()
			}
			pause(sshFailWait)
		case "publickey":
			r.flag()
			r.str()
			if blob := r.str(); r.ok && len(keys) < sshKeysKept {
				sum := sha256.Sum256(blob)
				if fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]); !slices.Contains(keys, fp) {
					keys = append(keys, fp)
				}
			}
		}
		if cred == nil {
			cred = protoCredential("ssh", user, nil)
		}
		if counted {
			if s.failed++; s.failed >= sshTries {
				hangUp(2, "Too many authentication failures")
				return detail()
			}
		}
		if s.send(append(sshString([]byte{sshAuthFailure}, []byte(sshMethods(p))), 0)) != nil {
			return detail()
		}
	}
}

// pause waits a random time between the two.
func pause(between [2]time.Duration) {
	if between[1] <= between[0] {
		return
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(between[1]-between[0])))
	if err == nil {
		time.Sleep(between[0] + time.Duration(n.Int64()))
	}
}

func sshPrime(text string) *big.Int {
	n, _ := new(big.Int).SetString(text, 16)
	return n
}

// The prime groups 14 and 16 of RFC 3526.
var (
	sshGroup14 = sshPrime("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
		"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
		"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
		"83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
		"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
		"15728E5A8AACAA68FFFFFFFFFFFFFFFF")
	sshGroup16 = sshPrime("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
		"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
		"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
		"83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
		"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
		"15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7" +
		"ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C" +
		"BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7" +
		"88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6" +
		"287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9" +
		"93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF")
)
