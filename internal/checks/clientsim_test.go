package checks

import (
	"testing"

	"ghosttls/internal/tlsx"
)

func TestClientProfilesParsed(t *testing.T) {
	if len(clientProfiles) < 100 {
		t.Fatalf("parsed %d client profiles, want >= 100", len(clientProfiles))
	}
	var current int
	for _, p := range clientProfiles {
		if p.current {
			current++
		}
	}
	if current < 20 {
		t.Errorf("only %d current clients parsed, want >= 20", current)
	}
	// Spot-check a well-known profile is present and well-formed.
	var found bool
	for _, p := range clientProfiles {
		if p.name == "" || p.highest == 0 {
			continue
		}
		if len(p.cipherNm) > 0 || len(p.suiteNm) > 0 {
			found = true
		}
	}
	if !found {
		t.Error("no profile had a usable cipher list")
	}
}

func TestClientVersionOffer(t *testing.T) {
	// A TLS 1.3-capable client gets a supported_versions span.
	p := clientProfile{lowest: tlsx.VerTLS10, highest: tlsx.VerTLS13}
	ver, sup := clientVersionOffer(p)
	if ver != tlsx.VerTLS13 {
		t.Errorf("legacy ver = %v, want TLS1.3", ver)
	}
	if len(sup) != 4 { // 1.3,1.2,1.1,1.0
		t.Errorf("supported_versions span = %d, want 4", len(sup))
	}
	// A TLS 1.2-max client uses legacy negotiation, no supported_versions.
	p2 := clientProfile{lowest: tlsx.VerTLS10, highest: tlsx.VerTLS12}
	ver2, sup2 := clientVersionOffer(p2)
	if ver2 != tlsx.VerTLS12 || sup2 != nil {
		t.Errorf("TLS1.2 client: got (%v, %v), want (TLS1.2, nil)", ver2, sup2)
	}
	// An SSLv2-floor client is clamped and still offered.
	p3 := clientProfile{lowest: tlsx.VerSSL20, highest: tlsx.VerTLS13}
	if ver3, _ := clientVersionOffer(p3); ver3 != tlsx.VerTLS13 {
		t.Errorf("SSLv2-floor client ver = %v, want TLS1.3", ver3)
	}
}

func TestParseHexVersion(t *testing.T) {
	cases := map[string]tlsx.Version{
		"0x0304": tlsx.VerTLS13,
		"0x0303": tlsx.VerTLS12,
		"0x0300": tlsx.VerSSL30,
	}
	for in, want := range cases {
		if got := parseHexVersion(in); got != want {
			t.Errorf("parseHexVersion(%q) = %v, want %v", in, got, want)
		}
	}
}
