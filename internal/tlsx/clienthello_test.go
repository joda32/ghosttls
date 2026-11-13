package tlsx

import (
	"encoding/binary"
	"testing"
)

// TestClientHelloFraming builds a ClientHello and checks that the record and
// handshake length fields are internally consistent and the fixed header bytes
// are correct.
func TestClientHelloFraming(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ver     Version
		recVer  Version
		hasExts bool
	}{
		{"TLS1.2", VerTLS12, VerTLS10, true},
		{"TLS1.3", VerTLS13, VerTLS10, true},
		{"SSLv3", VerSSL30, VerSSL30, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := &HelloOpts{
				Version:    tc.ver,
				Ciphers:    []CipherID{{0x13, 0x01}, {0xc0, 0x2b}, {0x00, 0xff}},
				ServerName: "example.com",
			}
			rec := buildClientHello(opts)
			if len(rec) < 5 {
				t.Fatal("record too short")
			}
			if rec[0] != recHandshake {
				t.Errorf("record type = %d, want %d", rec[0], recHandshake)
			}
			if got := Version(binary.BigEndian.Uint16(rec[1:3])); got != tc.recVer {
				t.Errorf("record version = %04x, want %04x", uint16(got), uint16(tc.recVer))
			}
			recLen := int(binary.BigEndian.Uint16(rec[3:5]))
			if recLen != len(rec)-5 {
				t.Errorf("record length field %d != actual %d", recLen, len(rec)-5)
			}
			// Handshake header
			hs := rec[5:]
			if hs[0] != hsClientHello {
				t.Errorf("handshake type = %d, want %d", hs[0], hsClientHello)
			}
			hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if hsLen != len(hs)-4 {
				t.Errorf("handshake length field %d != actual %d", hsLen, len(hs)-4)
			}
			// legacy_version is always 0x0303 for 1.3, else the version.
			lv := Version(binary.BigEndian.Uint16(hs[4:6]))
			wantLV := tc.ver
			if tc.ver >= VerTLS13 {
				wantLV = VerTLS12
			}
			if lv != wantLV {
				t.Errorf("legacy_version = %04x, want %04x", uint16(lv), uint16(wantLV))
			}
			// For TLS1.3 we must send a 32-byte legacy_session_id (middlebox compat).
			sidLen := int(hs[4+2+32]) // after legacy_version(2)+random(32)
			if tc.ver >= VerTLS13 && sidLen != 32 {
				t.Errorf("TLS1.3 session_id len = %d, want 32", sidLen)
			}
			if tc.ver < VerTLS13 && sidLen != 0 {
				t.Errorf("pre-1.3 session_id len = %d, want 0", sidLen)
			}
		})
	}
}

func TestKeyShareGeneration(t *testing.T) {
	ks, err := generateKeyShare(groupX25519)
	if err != nil {
		t.Fatalf("generateKeyShare: %v", err)
	}
	if len(ks.pub) != 32 {
		t.Errorf("X25519 public key = %d bytes, want 32", len(ks.pub))
	}
	if _, err := generateKeyShare(groupFFDHE2048); err == nil {
		t.Error("expected error generating key share for FFDHE group")
	}
}
