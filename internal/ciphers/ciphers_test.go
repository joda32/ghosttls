package ciphers

import "testing"

func TestLoadDB(t *testing.T) {
	db, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(db.All) < 300 {
		t.Fatalf("expected >=300 ciphers, got %d", len(db.All))
	}
	// A well-known TLS 1.3 suite.
	c := db.ByCode(ID{0x13, 0x02})
	if c == nil {
		t.Fatal("0x13,0x02 not found")
	}
	if c.OpenSSLName != "TLS_AES_256_GCM_SHA384" {
		t.Errorf("ossl name = %q", c.OpenSSLName)
	}
	if c.Proto != "TLSv1.3" || c.Enc != "AESGCM(256)" || c.Mac != "AEAD" {
		t.Errorf("unexpected fields: proto=%q enc=%q mac=%q", c.Proto, c.Enc, c.Mac)
	}
	// An export cipher.
	e := db.ByCode(ID{0x00, 0x62})
	if e == nil || !e.Export {
		t.Errorf("0x00,0x62 export flag not detected: %+v", e)
	}
	// An SSLv2 3-byte cipher is indexed separately, not in byCode.
	if db.ByCode(ID{0x01, 0x00}) != nil {
		t.Error("SSLv2 3-byte code leaked into byCode index")
	}
}

func TestLoadLists(t *testing.T) {
	l, err := LoadLists()
	if err != nil {
		t.Fatalf("LoadLists: %v", err)
	}
	if len(l.TLS13) != 9 {
		t.Errorf("TLS13 list = %d, want 9", len(l.TLS13))
	}
	if l.TLS13[0] != (ID{0x13, 0x01}) {
		t.Errorf("TLS13[0] = %v, want 13,01", l.TLS13[0])
	}
	if len(l.TLS12) < 100 {
		t.Errorf("TLS12 list = %d, want >=100", len(l.TLS12))
	}
	// TLS_CIPHER ends with the SCSV marker 00,ff.
	last := l.TLS[len(l.TLS)-1]
	if last != (ID{0x00, 0xff}) {
		t.Errorf("TLS last = %v, want 00,ff", last)
	}
}
