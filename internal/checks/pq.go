package checks

import (
	"strings"

	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

// pqGroup is one post-quantum / hybrid named group ghosttls probes for.
type pqGroup struct {
	id       uint16
	name     string
	obsolete bool // a pre-standard draft, kept only for legacy detection
}

// pqGroups are the hybrid post-quantum key-exchange groups, most relevant first.
// X25519MLKEM768 (0x11EC) is the IETF-recommended hybrid (RFC 10024, IANA
// "Recommended: Y"); SecP256r1MLKEM768 / SecP384r1MLKEM1024 are the other
// standardized hybrids; X25519Kyber768Draft00 (0x6399) is the obsolete
// pre-standard draft that RFC 10024 deprecates, flagged if a server still offers
// it. All are ML-KEM (FIPS 203) based and TLS 1.3 only.
var pqGroups = []pqGroup{
	{0x11EC, "X25519MLKEM768", false},
	{0x11EB, "SecP256r1MLKEM768", false},
	{0x11ED, "SecP384r1MLKEM1024", false},
	{0x6399, "X25519Kyber768Draft00", true},
}

// PQKeyExchange reports whether the server offers post-quantum (hybrid) key
// exchange. Each group is advertised alone in supported_groups with no key_share
// for it; a server that supports the group answers with a HelloRetryRequest
// selecting it (tlsx.ProbeGroup treats that as support), so no ML-KEM key
// material has to be generated. Hybrid PQ key exchange exists in TLS 1.3 only.
//
// This is a forward-looking, informational check: not offering PQ is not a
// current-standard failure (so it does not affect the grade), but a server with
// PQ key exchange resists "harvest now, decrypt later" attacks on recorded
// traffic.
func (s *Scanner) PQKeyExchange(r *report.Result) {
	if !s.supported[tlsx.VerTLS13] {
		add(r, "PQ_key_exchange", report.SevInfo, "not offered (hybrid post-quantum key exchange requires TLS 1.3)", "", "")
		return
	}
	suites := toTLSX(s.Lists.TLS13)
	if len(suites) == 0 {
		return
	}
	sup := []tlsx.Version{tlsx.VerTLS13}

	var current, obsolete []string
	for _, g := range pqGroups {
		ok, err := tlsx.ProbeGroup(s.Target, tlsx.VerTLS13, g.id, suites, sup)
		if err != nil || !ok {
			continue
		}
		if g.obsolete {
			obsolete = append(obsolete, g.name)
		} else {
			current = append(current, g.name)
		}
	}

	switch {
	case len(current) > 0:
		msg := "offered: " + strings.Join(current, " ")
		if len(obsolete) > 0 {
			msg += " (plus obsolete draft: " + strings.Join(obsolete, " ") + ")"
		}
		add(r, "PQ_key_exchange", report.SevOK, msg, "", "")
	case len(obsolete) > 0:
		add(r, "PQ_key_exchange", report.SevLow,
			"only the obsolete pre-standard draft offered: "+strings.Join(obsolete, " ")+" -- should move to X25519MLKEM768", "", "")
	default:
		add(r, "PQ_key_exchange", report.SevInfo, "not offered (no hybrid post-quantum key exchange)", "", "")
	}
}
