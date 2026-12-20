package listener

import "errors"

// A minimal BER/DER reader and writer for the protocols that speak it (LDAP,
// SNMP, SPNEGO, CredSSP). Definite lengths only; every length is checked
// against what is left, so hostile input cannot index past its buffer.

var errBER = errors.New("malformed BER")

type tlv struct {
	tag   byte
	value []byte
}

// readTLV reads one element from b and returns it and the rest.
func readTLV(b []byte) (tlv, []byte, error) {
	if len(b) < 2 {
		return tlv{}, nil, errBER
	}
	tag, n := b[0], int(b[1])
	b = b[2:]
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 3 || len(b) < k {
			return tlv{}, nil, errBER
		}
		n = 0
		for _, c := range b[:k] {
			n = n<<8 | int(c)
		}
		b = b[k:]
	}
	if n > len(b) {
		return tlv{}, nil, errBER
	}
	return tlv{tag, b[:n]}, b[n:], nil
}

// children reads every element of a constructed value.
func children(b []byte) ([]tlv, error) {
	var out []tlv
	for len(b) > 0 && len(out) < 64 {
		t, rest, err := readTLV(b)
		if err != nil {
			return out, err
		}
		out = append(out, t)
		b = rest
	}
	return out, nil
}

func berInt(b []byte) int {
	n := 0
	for i, c := range b {
		if i >= 4 {
			break
		}
		n = n<<8 | int(c)
	}
	return n
}

func derLen(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n < 0x100:
		return []byte{0x81, byte(n)}
	case n < 0x10000:
		return []byte{0x82, byte(n >> 8), byte(n)}
	default:
		return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	}
}

// der builds one element from its tag and the concatenation of parts.
func der(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := append([]byte{tag}, derLen(n)...)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func derInt(v int) []byte {
	if v >= 0 && v < 0x80 {
		return der(0x02, []byte{byte(v)})
	}
	var b []byte
	for x := v; x > 0; x >>= 8 {
		b = append([]byte{byte(x)}, b...)
	}
	if len(b) == 0 || b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return der(0x02, b)
}

// oidString writes a BER object identifier in dotted form.
func oidString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	out := []byte{}
	out = appendUint(out, int(b[0]/40))
	out = append(out, '.')
	out = appendUint(out, int(b[0]%40))
	v := 0
	for _, c := range b[1:] {
		v = v<<7 | int(c&0x7f)
		if c&0x80 == 0 {
			out = append(out, '.')
			out = appendUint(out, v)
			v = 0
		}
		if len(out) > 120 {
			break
		}
	}
	return string(out)
}

func appendUint(b []byte, v int) []byte {
	if v >= 10 {
		b = appendUint(b, v/10)
	}
	return append(b, byte('0'+v%10))
}
