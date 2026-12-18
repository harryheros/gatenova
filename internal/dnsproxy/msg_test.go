package dnsproxy

import (
	"encoding/binary"
	"testing"
)

func TestUDPSize(t *testing.T) {
	if n := udpSize(query(1, "a.test", 0)); n != 512 {
		t.Fatalf("no OPT: %d", n)
	}
	if n := udpSize(query(1, "a.test", 1232)); n != 1232 {
		t.Fatalf("OPT 1232: %d", n)
	}
	if n := udpSize(query(1, "a.test", 100)); n != 512 {
		t.Fatalf("OPT below 512 counts as 512: %d", n)
	}
	if n := udpSize([]byte{1, 2, 3}); n != 512 {
		t.Fatalf("garbage: %d", n)
	}
}

func TestSameQuestionIgnoresCase(t *testing.T) {
	if !sameQuestion(query(1, "Check.Test", 0), query(2, "check.test", 0)) {
		t.Fatal("case must not matter")
	}
	if sameQuestion(query(1, "a.test", 0), query(1, "b.test", 0)) {
		t.Fatal("different names")
	}
}

func TestReplyKeepsIDAndQuestion(t *testing.T) {
	q := query(0x4242, "x.test", 1232)
	r := reply(q, rcodeServFail, false)
	if binary.BigEndian.Uint16(r) != 0x4242 || r[2]&0x80 == 0 || r[2]&0x01 == 0 || rcode(r) != rcodeServFail || !sameQuestion(q, r) {
		t.Fatalf("%x", r)
	}
	if binary.BigEndian.Uint16(r[10:]) != 0 {
		t.Fatal("no additional records in the reply")
	}
}

func TestMalformedNamesRejected(t *testing.T) {
	q := query(1, "a.test", 0)
	q[12] = 0x80 // reserved label type
	if _, err := questionEnd(q); err == nil {
		t.Fatal("accepted")
	}
	loop := make([]byte, headerLen+200)
	binary.BigEndian.PutUint16(loop[4:], 1)
	for i := headerLen; i < len(loop); i++ {
		loop[i] = 1
	}
	if _, err := questionEnd(loop); err == nil {
		t.Fatal("accepted a name without an end")
	}
}
