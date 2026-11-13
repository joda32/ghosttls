package tlsx

import "testing"

func TestSplitHandshake(t *testing.T) {
	// Two messages: type 2 (len 1), type 14 (len 0).
	hs := []byte{0x02, 0x00, 0x00, 0x01, 0xAA, 0x0E, 0x00, 0x00, 0x00}
	msgs := splitHandshake(hs)
	if len(msgs) != 2 {
		t.Fatalf("got %d messages, want 2", len(msgs))
	}
	if msgs[0].typ != 0x02 || len(msgs[0].body) != 1 || msgs[0].body[0] != 0xAA {
		t.Errorf("msg0 wrong: %+v", msgs[0])
	}
	if msgs[1].typ != 0x0E || len(msgs[1].body) != 0 {
		t.Errorf("msg1 wrong: %+v", msgs[1])
	}
}

func TestParseDHServerKeyExchange(t *testing.T) {
	// dh_p = 2 bytes {0xFF,0xF1}, dh_g = 1 byte {0x02}, dh_Ys = 2 bytes.
	body := []byte{
		0x00, 0x02, 0xFF, 0xF1, // p
		0x00, 0x01, 0x02, // g
		0x00, 0x02, 0x12, 0x34, // Ys
		0x04, 0x01, 0xDE, 0xAD, // trailing signature (ignored)
	}
	dh, ok := parseDHServerKeyExchange(body)
	if !ok {
		t.Fatal("parse failed")
	}
	if dh.PrimeBits() != 16 {
		t.Errorf("PrimeBits = %d, want 16", dh.PrimeBits())
	}
	if normalizeHex(dh.P) != "FFF1" {
		t.Errorf("prime hex = %q, want FFF1", normalizeHex(dh.P))
	}
}

func TestParseDHServerKeyExchangeTruncated(t *testing.T) {
	if _, ok := parseDHServerKeyExchange([]byte{0x00, 0x05, 0x01}); ok {
		t.Error("expected failure on truncated vector")
	}
}

func TestRobotPaddedPMSLength(t *testing.T) {
	for _, pubBytes := range []int{128, 256, 384, 512} {
		for testnum := 0; testnum < 5; testnum++ {
			got := robotPaddedPMS(testnum, pubBytes, 0x03, 0x03)
			if len(got) != pubBytes {
				t.Errorf("pubBytes=%d test=%d: length %d, want %d", pubBytes, testnum, len(got), pubBytes)
			}
		}
	}
	// Variant 0 must start with the valid PKCS#1 type-2 header; variant 1 must not.
	v0 := robotPaddedPMS(0, 256, 0x03, 0x03)
	if v0[0] != 0x00 || v0[1] != 0x02 {
		t.Errorf("variant 0 header = %x %x, want 00 02", v0[0], v0[1])
	}
	v1 := robotPaddedPMS(1, 256, 0x03, 0x03)
	if v1[0] == 0x00 && v1[1] == 0x02 {
		t.Error("variant 1 should have a corrupted header")
	}
}

func TestRobotFixedConstants(t *testing.T) {
	if len(robotPMS) != 46 {
		t.Errorf("robotPMS = %d bytes, want 46", len(robotPMS))
	}
	if len(robotFinished) != 64 {
		t.Errorf("robotFinished = %d bytes, want 64", len(robotFinished))
	}
}
