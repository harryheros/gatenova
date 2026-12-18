package dnsproxy

import (
	"encoding/binary"
	"errors"
)

// The proxy treats DNS messages as opaque bytes. It only reads what it
// needs: the ID, the question (to match answers to queries) and the
// EDNS(0) UDP size the asker can receive.

const headerLen = 12

var errMalformed = errors.New("malformed DNS message")

// skipName returns the offset just past the domain name at off.
func skipName(b []byte, off int) (int, error) {
	for hops := 0; hops < 128; hops++ {
		if off >= len(b) {
			return 0, errMalformed
		}
		l := int(b[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xc0 == 0xc0: // compression pointer ends the name
			if off+2 > len(b) {
				return 0, errMalformed
			}
			return off + 2, nil
		case l&0xc0 != 0:
			return 0, errMalformed
		}
		off += 1 + l
	}
	return 0, errMalformed
}

// questionEnd returns the offset just past the question section.
func questionEnd(b []byte) (int, error) {
	if len(b) < headerLen {
		return 0, errMalformed
	}
	off := headerLen
	for n := binary.BigEndian.Uint16(b[4:]); n > 0; n-- {
		var err error
		if off, err = skipName(b, off); err != nil {
			return 0, err
		}
		off += 4
		if off > len(b) {
			return 0, errMalformed
		}
	}
	return off, nil
}

// udpSize is the largest UDP answer the asker accepts: the EDNS(0) size
// from its OPT record, or 512 without one.
func udpSize(q []byte) int {
	off, err := questionEnd(q)
	if err != nil {
		return 512
	}
	rrs := int(binary.BigEndian.Uint16(q[6:])) + int(binary.BigEndian.Uint16(q[8:]))
	ar := int(binary.BigEndian.Uint16(q[10:]))
	for i := 0; i < rrs+ar; i++ {
		if off, err = skipName(q, off); err != nil || off+10 > len(q) {
			return 512
		}
		typ := binary.BigEndian.Uint16(q[off:])
		class := int(binary.BigEndian.Uint16(q[off+2:]))
		rdlen := int(binary.BigEndian.Uint16(q[off+8:]))
		if i >= rrs && typ == 41 { // OPT: the class field is the UDP size
			return max(class, 512)
		}
		off += 10 + rdlen
	}
	return 512
}

// sameQuestion reports whether an answer is for this query. Names are
// compared without regard to ASCII letter case; QTYPE and QCLASS are
// compared strictly byte-for-byte.
func sameQuestion(q, r []byte) bool {
	qe, err := questionEnd(q)
	if err != nil {
		return false
	}
	re, err := questionEnd(r)
	if err != nil || re != qe || binary.BigEndian.Uint16(q[4:]) != binary.BigEndian.Uint16(r[4:]) {
		return false
	}
	off := headerLen
	for n := binary.BigEndian.Uint16(q[4:]); n > 0; n-- {
		qNameEnd, err := skipName(q, off)
		if err != nil {
			return false
		}
		rNameEnd, err := skipName(r, off)
		if err != nil || qNameEnd != rNameEnd {
			return false
		}
		for i := off; i < qNameEnd; i++ {
			a, b := q[i], r[i]
			if 'A' <= a && a <= 'Z' {
				a += 'a' - 'A'
			}
			if 'A' <= b && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				return false
			}
		}
		// QTYPE (2 bytes) + QCLASS (2 bytes) must match exactly.
		for i := qNameEnd; i < qNameEnd+4; i++ {
			if q[i] != r[i] {
				return false
			}
		}
		off = qNameEnd + 4
	}
	return off == qe
}

// validAnswer checks that r answers q: a response, same ID, same question.
func validAnswer(q, r []byte) bool {
	return len(r) >= headerLen && r[2]&0x80 != 0 && r[0] == q[0] && r[1] == q[1] && sameQuestion(q, r)
}

// reply builds a header-and-question answer to q with the given rcode,
// optionally marked truncated.
func reply(q []byte, rcode byte, truncated bool) []byte {
	end, err := questionEnd(q)
	if err != nil {
		end = headerLen
	}
	r := make([]byte, end)
	copy(r, q[:end])
	r[2] = 0x80 | (q[2] & 0x79) // QR, keep opcode and RD
	if truncated {
		r[2] |= 0x02
	}
	r[3] = 0x80 | rcode // RA
	binary.BigEndian.PutUint16(r[6:], 0)
	binary.BigEndian.PutUint16(r[8:], 0)
	binary.BigEndian.PutUint16(r[10:], 0)
	if end == headerLen {
		binary.BigEndian.PutUint16(r[4:], 0)
	}
	return r
}

// truncate turns an answer too big for UDP into an empty one with the TC
// bit, so the asker repeats the question over TCP.
func truncate(r []byte) []byte {
	t := reply(r, r[3]&0x0f, true)
	t[2] = r[2] | 0x02
	t[3] = r[3]
	return t
}

const (
	rcodeServFail = 2
	rcodeNXDomain = 3
)

// questionName extracts the first question's domain name (lowercased, no
// trailing dot) from a DNS message.
func questionName(b []byte) (string, bool) {
	if len(b) < headerLen || binary.BigEndian.Uint16(b[4:]) == 0 {
		return "", false
	}
	var out []byte
	off := headerLen
	for hops := 0; hops < 128; hops++ {
		if off >= len(b) {
			return "", false
		}
		l := int(b[off])
		if l == 0 {
			return string(out), len(out) > 0
		}
		if l&0xc0 != 0 || off+1+l > len(b) {
			return "", false
		}
		if len(out) > 0 {
			out = append(out, '.')
		}
		for i := off + 1; i < off+1+l; i++ {
			c := b[i]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			out = append(out, c)
		}
		off += 1 + l
	}
	return "", false
}

// probeQuery asks for the root name servers: tiny, always answerable.
func probeQuery(id uint16) []byte {
	q := make([]byte, headerLen+5)
	binary.BigEndian.PutUint16(q, id)
	q[2] = 0x01                          // RD
	binary.BigEndian.PutUint16(q[4:], 1) // QDCOUNT
	// q[12] = 0: the root name
	binary.BigEndian.PutUint16(q[13:], 2) // NS
	binary.BigEndian.PutUint16(q[15:], 1) // IN
	return q
}
