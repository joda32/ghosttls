package checks

import (
	"encoding/binary"
	"testing"
)

// TestParseCAA builds a minimal DNS response carrying one CAA record (with a
// compressed answer name) and checks the parser extracts flags/tag/value.
func TestParseCAA(t *testing.T) {
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:], 0x1234)
	binary.BigEndian.PutUint16(hdr[2:], 0x8180) // QR+RD+RA
	binary.BigEndian.PutUint16(hdr[4:], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(hdr[6:], 1)      // ANCOUNT
	msg := append([]byte{}, hdr...)

	// Question: example.com IN CAA
	msg = append(msg, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0)
	msg = append(msg, 0x01, 0x01, 0x00, 0x01) // QTYPE 257, QCLASS IN

	// Answer: compressed name -> offset 12, CAA record.
	ans := []byte{0xc0, 0x0c, 0x01, 0x01, 0x00, 0x01, 0, 0, 0, 60}
	rdata := append([]byte{0, 5}, []byte("issue")...)
	rdata = append(rdata, []byte("letsencrypt.org")...)
	rdlen := make([]byte, 2)
	binary.BigEndian.PutUint16(rdlen, uint16(len(rdata)))
	ans = append(ans, rdlen...)
	ans = append(ans, rdata...)
	msg = append(msg, ans...)

	recs, err := parseCAA(msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0] != `0 issue "letsencrypt.org"` {
		t.Fatalf("parseCAA = %v, want [`0 issue \"letsencrypt.org\"`]", recs)
	}
}

// TestBuildDNSQuery sanity-checks the query encoding (header + question).
func TestBuildDNSQuery(t *testing.T) {
	q := buildDNSQuery("a.example.com", 257)
	if binary.BigEndian.Uint16(q[2:]) != 0x0100 { // RD set
		t.Errorf("flags = %#04x, want 0x0100", binary.BigEndian.Uint16(q[2:]))
	}
	if binary.BigEndian.Uint16(q[4:]) != 1 {
		t.Errorf("QDCOUNT != 1")
	}
	// Question name labels: 1 'a' 7 'example' 3 'com' 0
	want := []byte{1, 'a', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}
	got := q[12 : 12+len(want)]
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("question name mismatch at %d: got %v want %v", i, got, want)
		}
	}
	// QTYPE should be 257 (CAA).
	if binary.BigEndian.Uint16(q[12+len(want):]) != 257 {
		t.Errorf("QTYPE != 257")
	}
}
