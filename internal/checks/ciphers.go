package checks

import (
	"fmt"
	"strings"

	"ghosttls/internal/ciphers"
	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

// scsv is the TLS_EMPTY_RENEGOTIATION_INFO_SCSV marker; offered but never
// negotiated as a real cipher.
var scsv = tlsx.CipherID{0x00, 0xff}

// Ciphers implements per-protocol cipher enumeration (testssl
// ciphers_by_strength / run_cipher_per_proto): for each supported protocol it
// discovers every accepted cipher via the connect→read-negotiated→remove→repeat
// loop.
func (s *Scanner) Ciphers(r *report.Result) {
	defs := []struct {
		ver   tlsx.Version
		label string
		cand  []tlsx.CipherID
		s13   bool
	}{
		{tlsx.VerSSL30, "SSLv3", toTLSX(s.Lists.TLS), false},
		{tlsx.VerTLS10, "TLS1", toTLSX(s.Lists.TLS), false},
		{tlsx.VerTLS11, "TLS1_1", toTLSX(s.Lists.TLS), false},
		{tlsx.VerTLS12, "TLS1_2", toTLSX(s.Lists.TLS12), false},
		{tlsx.VerTLS13, "TLS1_3", toTLSX(s.Lists.TLS13), true},
	}
	for _, d := range defs {
		if !s.supported[d.ver] {
			continue
		}
		var supVers []tlsx.Version
		if d.s13 {
			supVers = []tlsx.Version{tlsx.VerTLS13}
		}
		found := s.enumerate(d.ver, d.cand, supVers)
		if len(found) == 0 {
			continue
		}
		// Cache accepted ciphers for later checks (vulnerabilities, rating).
		for _, c := range found {
			s.offered[d.ver] = append(s.offered[d.ver], ciphers.ID(c))
		}
		names := make([]string, 0, len(found))
		for _, c := range found {
			meta := s.DB.ByCode(ciphers.ID(c))
			name := ciphers.ID(c).Hex()
			if meta != nil {
				name = meta.OpenSSLName
			}
			names = append(names, name)
			sev := cipherSeverity(meta)
			id := fmt.Sprintf("cipher_%s_%02x%02x", strings.ToLower(d.label), c[0], c[1])
			add(r, id, sev, fmt.Sprintf("%s  %s", ciphers.ID(c).Hex(), name), "", "")
		}
		add(r, "supportedciphers_"+strings.ToLower(d.label), report.SevInfo,
			fmt.Sprintf("%d ciphers offered: %s", len(found), strings.Join(names, " ")), "", "")
	}
}

// enumerate returns every cipher the server accepts for the given version,
// starting from the candidate list. Our candidate lists are all <128 entries,
// so no chunking is needed.
func (s *Scanner) enumerate(ver tlsx.Version, candidate []tlsx.CipherID, supVers []tlsx.Version) []tlsx.CipherID {
	remaining := make([]tlsx.CipherID, 0, len(candidate))
	for _, c := range candidate {
		if c != scsv {
			remaining = append(remaining, c)
		}
	}
	var found []tlsx.CipherID
	for len(remaining) > 0 {
		offer := append(append([]tlsx.CipherID{}, remaining...), scsv)
		res, err := tlsx.Probe(s.Target, ver, offer, supVers)
		if err != nil || !res.Accepted {
			break
		}
		if res.Cipher == scsv {
			break
		}
		idx := indexOf(remaining, res.Cipher)
		if idx < 0 {
			// Server picked a cipher we didn't offer, or a repeat: stop to avoid
			// an infinite loop.
			break
		}
		found = append(found, res.Cipher)
		remaining = append(remaining[:idx], remaining[idx+1:]...)
	}
	return found
}

func indexOf(s []tlsx.CipherID, c tlsx.CipherID) int {
	for i, v := range s {
		if v == c {
			return i
		}
	}
	return -1
}

// cipherSeverity rates a cipher by its metadata, approximating testssl's
// cipher quality → severity mapping.
func cipherSeverity(c *ciphers.Cipher) report.Severity {
	if c == nil {
		return report.SevInfo
	}
	enc := strings.ToUpper(c.Enc)
	switch {
	case c.Export:
		return report.SevCritical
	case strings.Contains(enc, "NULL") || strings.EqualFold(c.Au, "None") || strings.Contains(strings.ToUpper(c.Kx), "ANON"):
		return report.SevCritical
	case strings.Contains(enc, "RC4"):
		return report.SevHigh
	case strings.Contains(enc, "DES(") && !strings.Contains(enc, "3DES"):
		return report.SevHigh // single DES / 56-bit
	case strings.Contains(enc, "3DES") || strings.Contains(enc, "IDEA") || strings.Contains(enc, "RC2"):
		return report.SevMedium
	case strings.EqualFold(c.Mac, "AEAD") && isForwardSecret(c.Kx):
		return report.SevOK
	case strings.EqualFold(c.Mac, "AEAD"):
		return report.SevLow // AEAD but no forward secrecy
	default:
		return report.SevLow // CBC/legacy MAC
	}
}

func isForwardSecret(kx string) bool {
	k := strings.ToUpper(kx)
	return strings.Contains(k, "ECDH") || strings.Contains(k, "DH") || k == "ANY"
}
