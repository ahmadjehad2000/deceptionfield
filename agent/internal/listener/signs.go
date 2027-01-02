package listener

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// What a client gives away of itself beyond what it says: how it greets in
// TLS, and how it types. The manager weighs them (driver.py): none of it proves
// anything alone.

// tlsSigns is a client's greeting.
type tlsSigns struct {
	fp     string // equal for clients that greet alike
	grease bool   // it holds the made-up values that Chrome and its relatives add
}

// greased says whether v is one of the values of RFC 8701.
func greased(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// readHello is what a greeting says: its ciphers, extensions, groups, signature
// schemes and protocols, without the made-up values. Extensions are sorted,
// because Chrome sends them in another order each time.
func readHello(h *tls.ClientHelloInfo) tlsSigns {
	var s tlsSigns
	sum := sha256.New()
	add := func(kind byte, values []uint16, sorted bool) {
		var kept []uint16
		for _, v := range values {
			if greased(v) {
				s.grease = true
			} else {
				kept = append(kept, v)
			}
		}
		if sorted {
			slices.Sort(kept)
		}
		sum.Write([]byte{kind})
		binary.Write(sum, binary.BigEndian, kept)
	}
	add('c', h.CipherSuites, false)
	add('e', h.Extensions, true)
	groups := make([]uint16, len(h.SupportedCurves))
	for i, g := range h.SupportedCurves {
		groups[i] = uint16(g)
	}
	add('g', groups, false)
	schemes := make([]uint16, len(h.SignatureSchemes))
	for i, v := range h.SignatureSchemes {
		schemes[i] = uint16(v)
	}
	add('s', schemes, false)
	add('v', h.SupportedVersions, false)
	for _, p := range h.SupportedProtos {
		sum.Write([]byte("p" + p))
	}
	s.fp = hex.EncodeToString(sum.Sum(nil)[:8])
	return s
}

// hears makes config note a greeting in s.
func hears(config *tls.Config, s *tlsSigns) *tls.Config {
	config.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		*s = readHello(h)
		return nil, nil
	}
	return config
}

func (s tlsSigns) wire() *wire.TLSSigns {
	if s.fp == "" {
		return nil
	}
	return &wire.TLSSigns{FP: s.fp, Grease: s.grease}
}

// typing is how the lines of a shell came: a person's characters come one by
// one, a program's line comes whole.
type typing struct {
	lines, whole int
	waits        []int // milliseconds from the prompt to the line
}

func (t *typing) line(whole bool, waited time.Duration) {
	t.lines++
	if whole {
		t.whole++
	}
	if len(t.waits) < 256 {
		t.waits = append(t.waits, int(waited.Milliseconds()))
	}
}

// facts are what a few lines tell; nothing for fewer.
func (t *typing) facts() []string {
	if t.lines < 3 {
		return nil
	}
	how := "by hand"
	if t.whole == t.lines {
		how = "whole lines"
	} else if t.whole > 0 {
		how = "mixed"
	}
	waits := slices.Clone(t.waits)
	sort.Ints(waits)
	return []string{"typed", how, "pause_ms", strconv.Itoa(waits[len(waits)/2])}
}
