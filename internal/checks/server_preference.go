package checks

import (
	"strings"

	"ghosttls/internal/ciphers"
	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

// ServerPreference implements run_server_preference (testssl L7331): it decides
// whether the server enforces its own cipher ordering by offering a cipher list
// forward and then reversed and checking whether the server picks the same
// cipher both times.
func (s *Scanner) ServerPreference(r *report.Result) {
	// Pick the best supported protocol <= TLS 1.2 to test ordering on.
	var ver tlsx.Version
	var cand []tlsx.CipherID
	switch {
	case s.supported[tlsx.VerTLS12]:
		ver, cand = tlsx.VerTLS12, toTLSX(s.Lists.TLS12)
	case s.supported[tlsx.VerTLS11]:
		ver, cand = tlsx.VerTLS11, toTLSX(s.Lists.TLS)
	case s.supported[tlsx.VerTLS10]:
		ver, cand = tlsx.VerTLS10, toTLSX(s.Lists.TLS)
	case s.supported[tlsx.VerSSL30]:
		ver, cand = tlsx.VerSSL30, toTLSX(s.Lists.TLS)
	default:
		return // only TLS 1.3 (ordering handled below) or nothing
	}

	// Exclude ChaCha20 suites from the forward/reverse probe. Some servers
	// (notably Cloudflare) bubble a ChaCha cipher to the top when the client
	// lists it first — a client-preference courtesy that is NOT the absence of a
	// server order. Leaving ChaCha in the list makes the forward and reverse
	// probes pick different ciphers and misreports "no server order"; testssl's
	// own forward/reverse list excludes ChaCha for exactly this reason.
	fwd := s.withoutChaCha(withoutSCSV(cand))
	rev := reversed(fwd)

	pick1, ok1 := s.negotiatedCipher(ver, append(fwd, scsv), nil)
	pick2, ok2 := s.negotiatedCipher(ver, append(rev, scsv), nil)
	if !ok1 || !ok2 {
		return
	}

	if pick1 == pick2 {
		msg := "Server enforces cipher order (" + s.cipherName(pick1) + " preferred at " + ver.String() + ")"
		if s.chachaPreference(ver) {
			msg += " -- server prioritizes ChaCha ciphers when preferred by clients"
		}
		add(r, "cipher_order", report.SevOK, msg, "", "")
	} else {
		add(r, "cipher_order", report.SevLow,
			"Server does NOT enforce cipher order; client preference wins at "+ver.String(), "", "")
	}

	// TLS 1.3 ordering: offer reversed 1.3 lists twice.
	if s.supported[tlsx.VerTLS13] {
		t13 := withoutSCSV(toTLSX(s.Lists.TLS13))
		sv := []tlsx.Version{tlsx.VerTLS13}
		p1, o1 := s.negotiatedCipher(tlsx.VerTLS13, append(t13, scsv), sv)
		p2, o2 := s.negotiatedCipher(tlsx.VerTLS13, append(reversed(t13), scsv), sv)
		if o1 && o2 {
			if p1 == p2 {
				add(r, "cipher_order-tls1_3", report.SevOK,
					"Server enforces cipher order at TLSv1.3 ("+s.cipherName(p1)+")", "", "")
			} else {
				add(r, "cipher_order-tls1_3", report.SevLow,
					"Server does NOT enforce cipher order at TLSv1.3", "", "")
			}
		}
	}
}

// negotiatedCipher probes once and returns the server's chosen cipher.
func (s *Scanner) negotiatedCipher(ver tlsx.Version, offer []tlsx.CipherID, supVers []tlsx.Version) (tlsx.CipherID, bool) {
	res, err := tlsx.Probe(s.Target, ver, offer, supVers)
	if err != nil || !res.Accepted {
		return tlsx.CipherID{}, false
	}
	return res.Cipher, true
}

func (s *Scanner) cipherName(c tlsx.CipherID) string {
	if meta := s.DB.ByCode(ciphers.ID(c)); meta != nil {
		return meta.OpenSSLName
	}
	return ciphers.ID(c).Hex()
}

// isChaCha reports whether a cipher ID is a ChaCha20-Poly1305 suite.
func (s *Scanner) isChaCha(c tlsx.CipherID) bool {
	meta := s.DB.ByCode(ciphers.ID(c))
	return meta != nil && strings.Contains(strings.ToUpper(meta.Enc), "CHACHA")
}

// withoutChaCha returns the list with ChaCha20 suites removed.
func (s *Scanner) withoutChaCha(in []tlsx.CipherID) []tlsx.CipherID {
	out := make([]tlsx.CipherID, 0, len(in))
	for _, c := range in {
		if !s.isChaCha(c) {
			out = append(out, c)
		}
	}
	return out
}

// chachaPreference detects the Cloudflare-style behaviour where the server picks
// a ChaCha cipher only when the client lists it first. It offers the server's
// own accepted ciphers with ChaCha at the front, then at the back, and reports
// true when the chosen cipher flips from ChaCha to non-ChaCha accordingly.
func (s *Scanner) chachaPreference(ver tlsx.Version) bool {
	var chacha, other []tlsx.CipherID
	for _, id := range s.offered[ver] {
		c := tlsx.CipherID(id)
		if s.isChaCha(c) {
			chacha = append(chacha, c)
		} else {
			other = append(other, c)
		}
	}
	if len(chacha) == 0 || len(other) == 0 {
		return false
	}
	first := append(append([]tlsx.CipherID{}, chacha...), other...)
	last := append(append([]tlsx.CipherID{}, other...), chacha...)
	p1, ok1 := s.negotiatedCipher(ver, append(first, scsv), nil)
	p2, ok2 := s.negotiatedCipher(ver, append(last, scsv), nil)
	return ok1 && ok2 && s.isChaCha(p1) && !s.isChaCha(p2)
}

func withoutSCSV(in []tlsx.CipherID) []tlsx.CipherID {
	out := make([]tlsx.CipherID, 0, len(in))
	for _, c := range in {
		if c != scsv {
			out = append(out, c)
		}
	}
	return out
}

func reversed(in []tlsx.CipherID) []tlsx.CipherID {
	out := make([]tlsx.CipherID, len(in))
	for i, c := range in {
		out[len(in)-1-i] = c
	}
	return out
}
