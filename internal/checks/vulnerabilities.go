package checks

import (
	"strings"

	"ghosttls/internal/ciphers"
	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

// Vulnerabilities implements the subset of testssl's run_* vulnerability checks
// that are determined from the offered protocols and ciphers (plus active
// probes for CRIME). It relies on Protocols() and Ciphers() having run so the
// supported-protocol and offered-cipher caches are populated.
func (s *Scanner) Vulnerabilities(r *report.Result) {
	s.vulnDROWN(r)
	s.vulnPOODLE(r)
	s.vulnBEAST(r)
	s.vulnSweet32(r)
	s.vulnFREAK(r)
	s.vulnLogjam(r)
	s.vulnRC4(r)
	s.vulnLucky13(r)
	s.vulnCRIME(r)
	// Active probes.
	s.vulnHeartbleed(r)
	s.vulnCCS(r)
	s.vulnFallbackSCSV(r)
	s.vulnSecureReneg(r)
	// M2 tail: active probes requiring flight/ServerKeyExchange/RSA analysis.
	s.vulnLogjamDHParams(r)
	s.vulnTicketbleed(r)
	s.vulnROBOT(r)
	s.vulnClientReneg(r)
	s.vulnWinshock(r)
	s.vulnOpossum(r)
}

// vulnWinshock implements run_winshock (CVE-2014-6321, Schannel). No Microsoft
// Schannel server supports TLS 1.3, so offering it means the host is not a
// vulnerable Schannel. Otherwise a server exposing modern AEAD/GCM ciphers
// (ARIA/CAMELLIA/CCM/ChaCha/GCM) is either patched Schannel or non-Microsoft.
func (s *Scanner) vulnWinshock(r *report.Result) {
	const cve, cwe = "CVE-2014-6321", "CWE-94"
	if s.supported[tlsx.VerTLS13] {
		add(r, "winshock", report.SevOK, "not vulnerable (TLS 1.3 offered; no Schannel server supports it)", cve, cwe)
		return
	}
	modern := s.anyOffered(func(c *ciphers.Cipher) bool {
		e := strings.ToUpper(c.Enc)
		return strings.Contains(e, "CHACHA") || strings.Contains(e, "ARIA") ||
			strings.Contains(e, "CAMELLIA") || strings.Contains(e, "CCM") || strings.Contains(e, "GCM")
	})
	if modern {
		add(r, "winshock", report.SevOK, "not vulnerable (modern AEAD/GCM ciphers present)", cve, cwe)
		return
	}
	add(r, "winshock", report.SevInfo,
		"not conclusively testable in socket mode; verify Schannel patches locally", cve, cwe)
}

// legacyTarget returns the best supported <=TLS1.2 version and its candidate
// cipher list, for probes that cannot use TLS 1.3.
func (s *Scanner) legacyTarget() (tlsx.Version, []tlsx.CipherID, bool) {
	switch {
	case s.supported[tlsx.VerTLS12]:
		return tlsx.VerTLS12, toTLSX(s.Lists.TLS12), true
	case s.supported[tlsx.VerTLS11]:
		return tlsx.VerTLS11, toTLSX(s.Lists.TLS), true
	case s.supported[tlsx.VerTLS10]:
		return tlsx.VerTLS10, toTLSX(s.Lists.TLS), true
	case s.supported[tlsx.VerSSL30]:
		return tlsx.VerSSL30, toTLSX(s.Lists.TLS), true
	default:
		return 0, nil, false
	}
}

// supportedVersionsDesc returns the offered protocol versions, highest first.
func (s *Scanner) supportedVersionsDesc() []tlsx.Version {
	all := []tlsx.Version{tlsx.VerTLS13, tlsx.VerTLS12, tlsx.VerTLS11, tlsx.VerTLS10, tlsx.VerSSL30}
	var out []tlsx.Version
	for _, v := range all {
		if s.supported[v] {
			out = append(out, v)
		}
	}
	return out
}

func (s *Scanner) vulnHeartbleed(r *report.Result) {
	ver, cand, ok := s.legacyTarget()
	if !ok {
		return // heartbeat is a <=TLS1.2 extension
	}
	vuln, err := tlsx.ProbeHeartbleed(s.Target, ver, cand)
	if err != nil {
		return
	}
	verdict(r, "heartbleed", vuln, report.SevCritical,
		"VULNERABLE -- server leaks memory via heartbeat", "not vulnerable",
		"CVE-2014-0160", "CWE-119")
}

func (s *Scanner) vulnCCS(r *report.Result) {
	ver, cand, ok := s.legacyTarget()
	if !ok {
		return
	}
	vuln, err := tlsx.ProbeCCS(s.Target, ver, cand)
	if err != nil {
		return
	}
	verdict(r, "ccs", vuln, report.SevHigh,
		"likely VULNERABLE -- early ChangeCipherSpec accepted", "not vulnerable",
		"CVE-2014-0224", "CWE-310")
}

func (s *Scanner) vulnFallbackSCSV(r *report.Result) {
	vers := s.supportedVersionsDesc()
	if len(vers) < 2 {
		add(r, "fallback_SCSV", report.SevInfo,
			"only one protocol version offered -- TLS_FALLBACK_SCSV not applicable", "", "")
		return
	}
	// Fall back to the second-highest supported version (below the server max).
	fallback := vers[1]
	var cand []tlsx.CipherID
	if fallback == tlsx.VerTLS12 {
		cand = toTLSX(s.Lists.TLS12)
	} else {
		cand = toTLSX(s.Lists.TLS)
	}
	prevented, handshakeOK, err := tlsx.ProbeFallbackSCSV(s.Target, fallback, cand)
	if err != nil {
		return
	}
	switch {
	case prevented:
		add(r, "fallback_SCSV", report.SevOK,
			"Downgrade attack prevention supported (TLS_FALLBACK_SCSV)", "", "")
	case handshakeOK:
		add(r, "fallback_SCSV", report.SevMedium,
			"Downgrade attack prevention NOT supported", "", "")
	default:
		add(r, "fallback_SCSV", report.SevInfo,
			"Downgrade attack prevention: inconclusive", "", "")
	}
}

func (s *Scanner) vulnSecureReneg(r *report.Result) {
	ver, cand, ok := s.legacyTarget()
	if !ok {
		return
	}
	res, err := tlsx.Probe(s.Target, ver, append(withoutSCSV(cand), scsv), nil)
	if err != nil || !res.Accepted {
		return
	}
	if res.SecureReneg {
		add(r, "secure_renego", report.SevOK, "Secure Renegotiation (RFC 5746) is supported", "", "")
	} else {
		add(r, "secure_renego", report.SevMedium, "Secure Renegotiation (RFC 5746) is NOT supported", "", "CWE-310")
	}
}

// anyOffered reports whether any accepted cipher (across all protocols) matches
// pred. cipherAt restricts to a single protocol.
func (s *Scanner) anyOffered(pred func(*ciphers.Cipher) bool) bool {
	for ver := range s.offered {
		if s.anyOfferedAt(ver, pred) {
			return true
		}
	}
	return false
}

func (s *Scanner) anyOfferedAt(ver tlsx.Version, pred func(*ciphers.Cipher) bool) bool {
	for _, id := range s.offered[ver] {
		if c := s.DB.ByCode(id); c != nil && pred(c) {
			return true
		}
	}
	return false
}

func verdict(r *report.Result, id string, vulnerable bool, sevIfVuln report.Severity, vulnText, okText, cve, cwe string) {
	if vulnerable {
		add(r, id, sevIfVuln, vulnText, cve, cwe)
	} else {
		add(r, id, report.SevOK, okText, cve, cwe)
	}
}

// isCBC reports a CBC-mode (non-AEAD, non-NULL) cipher.
func isCBC(c *ciphers.Cipher) bool {
	if isAEAD(c) || predNULL(c) {
		return false
	}
	e := strings.ToUpper(c.Enc)
	// After excluding AEAD and NULL, the remaining encrypt-then-MAC ciphers are
	// CBC block ciphers (AES/CAMELLIA/ARIA/SEED/DES/3DES/IDEA-CBC). RC4 is a
	// stream cipher, so exclude it.
	return !strings.Contains(e, "RC4")
}

func (s *Scanner) vulnDROWN(r *report.Result) {
	vuln := s.supported[tlsx.VerSSL20]
	verdict(r, "DROWN", vuln, report.SevCritical,
		"VULNERABLE -- SSLv2 offered", "not vulnerable (SSLv2 not offered)",
		"CVE-2016-0800", "CWE-310")
}

func (s *Scanner) vulnPOODLE(r *report.Result) {
	// POODLE (SSL): SSLv3 with a CBC cipher.
	vuln := s.supported[tlsx.VerSSL30] && s.anyOfferedAt(tlsx.VerSSL30, isCBC)
	verdict(r, "POODLE_SSL", vuln, report.SevHigh,
		"VULNERABLE -- SSLv3 with CBC ciphers", "not vulnerable (no SSLv3/CBC)",
		"CVE-2014-3566", "CWE-310")
}

func (s *Scanner) vulnBEAST(r *report.Result) {
	// BEAST: CBC ciphers on SSLv3 / TLS 1.0.
	vuln := (s.supported[tlsx.VerSSL30] && s.anyOfferedAt(tlsx.VerSSL30, isCBC)) ||
		(s.supported[tlsx.VerTLS10] && s.anyOfferedAt(tlsx.VerTLS10, isCBC))
	verdict(r, "BEAST", vuln, report.SevLow,
		"VULNERABLE -- CBC ciphers on TLS 1.0/SSLv3", "not vulnerable",
		"CVE-2011-3389", "CWE-20")
}

func (s *Scanner) vulnSweet32(r *report.Result) {
	// 64-bit block ciphers (3DES, DES, IDEA, RC2).
	pred := func(c *ciphers.Cipher) bool {
		e := strings.ToUpper(c.Enc)
		return strings.Contains(e, "3DES") || strings.Contains(e, "IDEA") ||
			strings.Contains(e, "RC2") || (strings.Contains(e, "DES(") && !strings.Contains(e, "3DES"))
	}
	vuln := s.anyOffered(pred)
	verdict(r, "SWEET32", vuln, report.SevMedium,
		"VULNERABLE -- 64-bit block cipher (3DES/DES/IDEA/RC2) offered", "not vulnerable",
		"CVE-2016-2183 CVE-2016-6329", "CWE-327")
}

func (s *Scanner) vulnFREAK(r *report.Result) {
	// Export ciphers with RSA key exchange.
	pred := func(c *ciphers.Cipher) bool {
		return c.Export && strings.Contains(strings.ToUpper(c.Kx), "RSA")
	}
	vuln := s.anyOffered(pred)
	verdict(r, "FREAK", vuln, report.SevHigh,
		"VULNERABLE -- export RSA ciphers offered", "not vulnerable (no export RSA ciphers)",
		"CVE-2015-0204", "CWE-310")
}

func (s *Scanner) vulnLogjam(r *report.Result) {
	// Export DHE ciphers (the common-primes / <1024-bit DH param check needs
	// ServerKeyExchange parsing; that refinement is a later milestone).
	pred := func(c *ciphers.Cipher) bool {
		return c.Export && strings.Contains(strings.ToUpper(c.Kx), "DH")
	}
	vuln := s.anyOffered(pred)
	verdict(r, "LOGJAM", vuln, report.SevHigh,
		"VULNERABLE -- export DHE ciphers offered", "not vulnerable (no export DHE ciphers)",
		"CVE-2015-4000", "CWE-310")
}

func (s *Scanner) vulnRC4(r *report.Result) {
	pred := func(c *ciphers.Cipher) bool { return strings.Contains(strings.ToUpper(c.Enc), "RC4") }
	vuln := s.anyOffered(pred)
	verdict(r, "RC4", vuln, report.SevHigh,
		"VULNERABLE -- RC4 ciphers offered", "not vulnerable (no RC4 ciphers)",
		"CVE-2013-2566 CVE-2015-2808", "CWE-310")
}

func (s *Scanner) vulnLucky13(r *report.Result) {
	vuln := s.anyOffered(isCBC)
	verdict(r, "LUCKY13", vuln, report.SevLow,
		"potentially VULNERABLE -- CBC ciphers offered", "not vulnerable (no CBC ciphers)",
		"CVE-2013-0169", "CWE-310")
}

func (s *Scanner) vulnCRIME(r *report.Result) {
	// Active probe: offer DEFLATE and see whether the server selects it.
	// Use the best supported protocol.
	var ver tlsx.Version
	var cand []tlsx.CipherID
	switch {
	case s.supported[tlsx.VerTLS12]:
		ver, cand = tlsx.VerTLS12, toTLSX(s.Lists.TLS12)
	case s.supported[tlsx.VerTLS11]:
		ver, cand = tlsx.VerTLS11, toTLSX(s.Lists.TLS)
	case s.supported[tlsx.VerTLS10]:
		ver, cand = tlsx.VerTLS10, toTLSX(s.Lists.TLS)
	default:
		return // TLS 1.3 has no record compression
	}
	accepted, comp, err := tlsx.ProbeCompression(s.Target, ver, cand)
	if err != nil || !accepted {
		return
	}
	verdict(r, "CRIME_TLS", comp != 0, report.SevMedium,
		"VULNERABLE -- TLS compression (DEFLATE) enabled", "not vulnerable (no TLS compression)",
		"CVE-2012-4929", "CWE-310")
}
