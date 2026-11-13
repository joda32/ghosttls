package tlsx

import (
	"encoding/hex"
	"testing"
)

// TestPRF12 checks the TLS 1.2 PRF (P_SHA256) against the widely-cited test
// vector (secret/label/seed -> first 32 output bytes), confirming the key
// derivation used by the renegotiation probe is correct.
func TestPRF12(t *testing.T) {
	secret, _ := hex.DecodeString("9bbe436ba940f017b17652849a71db35")
	seed, _ := hex.DecodeString("a0ba9f936cda311827a6f796ffd5198c")
	want := "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a"
	got := hex.EncodeToString(prf12(secret, "test label", seed, 32))
	if got != want {
		t.Fatalf("prf12 = %s, want %s", got, want)
	}
}

func TestIsGreaseValue(t *testing.T) {
	grease := []uint16{0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x8a8a, 0xfafa}
	for _, v := range grease {
		if !isGreaseValue(v) {
			t.Errorf("isGreaseValue(0x%04x) = false, want true", v)
		}
	}
	notGrease := []uint16{0x1301, 0xc02b, 0x0303, 0x0a0b, 0x1a2a, 0xabab}
	for _, v := range notGrease {
		if isGreaseValue(v) {
			t.Errorf("isGreaseValue(0x%04x) = true, want false", v)
		}
	}
}

// TestAEADAAD checks the TLS 1.2 AEAD additional_data layout.
func TestAEADAAD(t *testing.T) {
	aad := aeadAAD(0x0102030405060708, recHandshake, 0x1234)
	want := "01020304050607081603031234" // seq || type(0x16) || version(0x0303) || len(0x1234)
	got := hex.EncodeToString(aad)
	if got != want {
		t.Fatalf("aeadAAD = %s, want %s", got, want)
	}
}

// TestParseECDHEServerKeyExchange parses a named-curve SKE header.
func TestParseECDHEServerKeyExchange(t *testing.T) {
	// curve_type=3, named_curve=0x001d (x25519), pubkey_len=4, pubkey=DEADBEEF, sig...
	body, _ := hex.DecodeString("03001d04deadbeef0401aabb")
	cid, pub, ok := parseECDHEServerKeyExchange(body)
	if !ok || cid != 0x001d || hex.EncodeToString(pub) != "deadbeef" {
		t.Fatalf("parse SKE = (0x%04x, %x, %v), want (0x001d, deadbeef, true)", cid, pub, ok)
	}
}
