package checks

import (
	"strings"

	"ghosttls/internal/ciphers"
	"ghosttls/internal/curves"
	"ghosttls/internal/rating"
	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

// candidateCurves are the common named groups ghosttls enumerates, highest-use
// first. testssl reports these as "Elliptic curves offered".
var candidateCurves = []uint16{23, 24, 25, 29, 30} // P-256, P-384, P-521, x25519, x448

// Curves implements the elliptic-curve portion of run_pfs: it offers each
// candidate named group one at a time (with ECDHE ciphers) and reports which the
// server supports, feeding the weakest into the key-exchange grade.
func (s *Scanner) Curves(r *report.Result) {
	var ver tlsx.Version
	var sup []tlsx.Version
	switch {
	case s.supported[tlsx.VerTLS12]:
		ver = tlsx.VerTLS12
	case s.supported[tlsx.VerTLS13]:
		ver, sup = tlsx.VerTLS13, []tlsx.Version{tlsx.VerTLS13}
	case s.supported[tlsx.VerTLS11]:
		ver = tlsx.VerTLS11
	case s.supported[tlsx.VerTLS10]:
		ver = tlsx.VerTLS10
	default:
		return
	}
	ecdhe := s.ecdheCiphers(ver)
	if len(ecdhe) == 0 {
		return // no ECDHE suites to drive curve selection
	}
	var offered []string
	weakest := 0
	for _, g := range candidateCurves {
		ok, err := tlsx.ProbeGroup(s.Target, ver, g, append(ecdhe, scsv), sup)
		if err != nil || !ok {
			continue
		}
		offered = append(offered, curves.Name(g))
		if b := curves.Bits(g); b > 0 && (weakest == 0 || b < weakest) {
			weakest = b
		}
	}
	if len(offered) == 0 {
		return
	}
	add(r, "ECDHE_curves", report.SevInfo, "Elliptic curves offered: "+strings.Join(offered, " "), "", "")
	if weakest > 0 {
		// The ephemeral ECDHE curve participates in the key-exchange score.
		s.addKey(rating.KeyInfo{Type: "EC", Bits: weakest})
	}
}

// ecdheCiphers returns the ECDHE suites from the candidate list for the version,
// so a single-group probe forces the server onto that curve (or fails).
func (s *Scanner) ecdheCiphers(ver tlsx.Version) []tlsx.CipherID {
	var cand []ciphers.ID
	switch {
	case ver >= tlsx.VerTLS12:
		cand = s.Lists.TLS12
	default:
		cand = s.Lists.TLS
	}
	var out []tlsx.CipherID
	for _, id := range cand {
		meta := s.DB.ByCode(id)
		if meta != nil && strings.Contains(strings.ToUpper(meta.Kx), "ECDH") {
			out = append(out, tlsx.CipherID(id))
		}
	}
	return out
}
