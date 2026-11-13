package rating

import "testing"

// modernTLS is a flawless modern configuration: TLS 1.2+1.3 only, strong FS
// AEAD ciphers, a trusted 256-bit EC certificate.
func modernTLS() Input {
	return Input{
		Protocols:         map[Protocol]bool{TLS12: true, TLS13: true},
		CipherBits:        []int{256, 128},
		HasForwardSecrecy: true,
		HasAEAD:           true,
		CiphersKnown:      true,
		CertRetrieved:     true,
		KeyType:           "EC",
		KeyBits:           256,
		Trusted:           true,
	}
}

func TestModernConfigIsAPlus(t *testing.T) {
	g := Compute(modernTLS())
	if g.Grade != "A+" {
		t.Fatalf("modern TLS: grade = %q, want A+ (caps=%v warnings=%v)", g.Grade, g.CapReasons, g.Warnings)
	}
	if g.FinalScore == 0 {
		t.Fatalf("modern TLS: final score should be > 0, got 0")
	}
}

// TestDualCertKeyExchangeUsesWeakestKey checks that a dual-cert server (a
// 256-bit EC cert alongside an RSA-2048 companion) is scored on the weaker RSA
// key: EC-256 alone scores 100, but the RSA-2048 drops key exchange to 90,
// matching testssl's running-minimum KEY_EXCH_SCORE and its final score of 93.
func TestDualCertKeyExchangeUsesWeakestKey(t *testing.T) {
	ecOnly := modernTLS()
	if g := Compute(ecOnly); g.KeyExchangeScore != 100 {
		t.Fatalf("EC-256 only: key exchange = %d, want 100", g.KeyExchangeScore)
	}
	dual := modernTLS()
	dual.Keys = []KeyInfo{{Type: "EC", Bits: 256}, {Type: "RSA", Bits: 2048}}
	g := Compute(dual)
	if g.KeyExchangeScore != 90 {
		t.Fatalf("dual EC-256/RSA-2048: key exchange = %d, want 90", g.KeyExchangeScore)
	}
	if g.FinalScore != 93 {
		t.Fatalf("dual-cert final score = %d, want 93", g.FinalScore)
	}
	if g.Grade != "A+" {
		t.Fatalf("dual-cert grade = %q, want A+", g.Grade)
	}
}

func TestNoTLS13IsAMinus(t *testing.T) {
	in := modernTLS()
	in.Protocols = map[Protocol]bool{TLS12: true}
	g := Compute(in)
	if g.Grade != "A-" {
		t.Fatalf("no TLS1.3: grade = %q, want A- (warnings=%v)", g.Grade, g.Warnings)
	}
	if len(g.Warnings) == 0 {
		t.Fatalf("no TLS1.3: expected a grade warning")
	}
}

func TestSSLv2IsCappedF(t *testing.T) {
	in := modernTLS()
	in.Protocols[SSLv2] = true
	g := Compute(in)
	if g.Grade != "F" {
		t.Fatalf("SSLv2 offered: grade = %q, want F", g.Grade)
	}
	if g.FinalScore != 0 {
		t.Fatalf("SSLv2 offered: final score = %d, want 0", g.FinalScore)
	}
}

func TestTLS10CapsToB(t *testing.T) {
	in := modernTLS()
	in.Protocols[TLS10] = true
	g := Compute(in)
	if g.Grade != "B" {
		t.Fatalf("TLS1.0 offered: grade = %q, want B", g.Grade)
	}
}

func TestExpiredCertIsT(t *testing.T) {
	in := modernTLS()
	in.Expired = true
	g := Compute(in)
	if g.Grade != "T" {
		t.Fatalf("expired cert: grade = %q, want T", g.Grade)
	}
}

func TestHostMismatchIsM(t *testing.T) {
	in := modernTLS()
	in.HostMismatch = true
	in.Trusted = true
	g := Compute(in)
	if g.Grade != "M" {
		t.Fatalf("host mismatch: grade = %q, want M", g.Grade)
	}
}

func TestWeakRSAKeyCapsGrade(t *testing.T) {
	in := modernTLS()
	in.KeyType = "RSA"
	in.KeyBits = 1024 // <2048 -> score 80 -> B cap
	g := Compute(in)
	if g.Grade != "B" {
		t.Fatalf("1024-bit RSA: grade = %q, want B", g.Grade)
	}
	// A 512-bit key scores 40 -> F cap.
	in.KeyBits = 512
	if g := Compute(in); g.Grade != "F" {
		t.Fatalf("512-bit RSA: grade = %q, want F", g.Grade)
	}
}

func TestWeakCipherCapsF(t *testing.T) {
	in := modernTLS()
	in.CipherBits = []int{256, 56} // 56-bit DES -> <112 -> F
	g := Compute(in)
	if g.Grade != "F" {
		t.Fatalf("56-bit cipher: grade = %q, want F", g.Grade)
	}
}

func TestNoForwardSecrecyCapsB(t *testing.T) {
	in := modernTLS()
	in.HasForwardSecrecy = false
	g := Compute(in)
	if g.Grade != "B" {
		t.Fatalf("no FS: grade = %q, want B (caps=%v)", g.Grade, g.CapReasons)
	}
}

func TestHeartbleedCapsF(t *testing.T) {
	in := modernTLS()
	in.Heartbleed = true
	g := Compute(in)
	if g.Grade != "F" {
		t.Fatalf("heartbleed: grade = %q, want F", g.Grade)
	}
}

func TestScoreWeighting(t *testing.T) {
	// All categories 100 -> weighted 30+30+40 = 100.
	g := Compute(modernTLS())
	if g.ProtocolWeighted+g.KeyExchangeWeighted+g.CipherWeighted != g.FinalScore {
		t.Fatalf("weighted parts %d+%d+%d != final %d",
			g.ProtocolWeighted, g.KeyExchangeWeighted, g.CipherWeighted, g.FinalScore)
	}
}
