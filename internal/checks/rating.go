package checks

import (
	"fmt"
	"strconv"
	"strings"

	"ghosttls/internal/ciphers"
	"ghosttls/internal/rating"
	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

// Rating implements run_rating (testssl.sh L25060): it folds the cached
// protocol, cipher, certificate and vulnerability results into an SSL-Labs
// letter grade. It must run after Protocols/Ciphers/Certificate/Vulnerabilities.
func (s *Scanner) Rating(r *report.Result) {
	add(r, "rating_spec", report.SevInfo,
		"SSL Labs's 'SSL Server Rating Guide' (version 2009r)", "", "")
	add(r, "rating_doc", report.SevInfo,
		"https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide", "", "")

	in := s.ratingInput(r)
	g := rating.Compute(in)

	add(r, "protocol_support_score", report.SevInfo, strconv.Itoa(g.ProtocolScore), "", "")
	add(r, "protocol_support_score_weighted", report.SevInfo, strconv.Itoa(g.ProtocolWeighted), "", "")
	add(r, "key_exchange_score", report.SevInfo, strconv.Itoa(g.KeyExchangeScore), "", "")
	add(r, "key_exchange_score_weighted", report.SevInfo, strconv.Itoa(g.KeyExchangeWeighted), "", "")
	add(r, "cipher_strength_score", report.SevInfo, strconv.Itoa(g.CipherScore), "", "")
	add(r, "cipher_strength_score_weighted", report.SevInfo, strconv.Itoa(g.CipherWeighted), "", "")
	add(r, "final_score", report.SevInfo, strconv.Itoa(g.FinalScore), "", "")

	add(r, "overall_grade", gradeSeverity(g.Grade), g.Grade, "", "")

	for i, reason := range g.CapReasons {
		add(r, fmt.Sprintf("grade_cap_reason_%d", i+1), report.SevInfo, reason, "", "")
	}
	for i, w := range g.Warnings {
		add(r, fmt.Sprintf("grade_cap_warning_%d", i+1), report.SevInfo, w, "", "")
	}
}

// ratingInput gathers the cached scan state into a rating.Input.
func (s *Scanner) ratingInput(r *report.Result) rating.Input {
	in := rating.Input{
		Protocols: map[rating.Protocol]bool{
			rating.SSLv2: s.supported[tlsx.VerSSL20],
			rating.SSLv3: s.supported[tlsx.VerSSL30],
			rating.TLS10: s.supported[tlsx.VerTLS10],
			rating.TLS11: s.supported[tlsx.VerTLS11],
			rating.TLS12: s.supported[tlsx.VerTLS12],
			rating.TLS13: s.supported[tlsx.VerTLS13],
		},
		StartTLS: s.Target.StartTLS != "",
	}

	// Cipher strength / FS / AEAD / export across every offered cipher.
	seen := map[ciphers.ID]bool{}
	for ver := range s.offered {
		in.CiphersKnown = true
		for _, id := range s.offered[ver] {
			if seen[id] {
				continue
			}
			seen[id] = true
			meta := s.DB.ByCode(id)
			if meta == nil {
				continue
			}
			in.CipherBits = append(in.CipherBits, symmetricBits(meta))
			if isForwardSecret(meta.Kx) {
				in.HasForwardSecrecy = true
			}
			if strings.EqualFold(meta.Mac, "AEAD") {
				in.HasAEAD = true
			}
			if meta.Export {
				in.AnyExport = true
			}
		}
	}

	// Certificate facts.
	in.CertRetrieved = s.cert.retrieved
	in.KeyType = s.cert.keyType
	in.KeyBits = s.cert.keyBits
	// Key exchange scores the weakest of: every leaf's key plus the ephemeral
	// ECDHE curve / DHE prime captured by Curves() and the Logjam DH probe.
	in.Keys = append(append([]rating.KeyInfo{}, s.cert.keys...), s.extraKeys...)
	in.SigSHA1 = s.cert.sigSHA1
	in.SigMD5 = s.cert.sigMD5
	in.Trusted = s.cert.trusted
	in.Expired = s.cert.expired
	in.SelfSigned = s.cert.selfSigned
	in.HostMismatch = s.cert.hostMismatch

	// Vulnerability verdicts, read back from the findings the vuln checks
	// emitted: a vulnerable host is reported at MEDIUM or above, a safe one at OK.
	in.Heartbleed = findingAtLeast(r, "heartbleed", report.SevHigh)
	in.Robot = findingAtLeast(r, "ROBOT", report.SevMedium)
	in.Ticketbleed = findingAtLeast(r, "ticketbleed", report.SevHigh)

	// Caps/warnings contributed by the HTTP header checks.
	in.ExtraCaps = s.extraCaps
	in.ExtraWarnings = s.extraWarnings
	return in
}

// symmetricBits extracts the symmetric key size (bits) from a cipher's Enc
// field, e.g. "AESGCM(256)" -> 256, "3DES(168)" -> 168, "None" -> 0. This
// mirrors testssl's set_ciph_str_score strength extraction.
func symmetricBits(c *ciphers.Cipher) int {
	lp := strings.IndexByte(c.Enc, '(')
	rp := strings.IndexByte(c.Enc, ')')
	if lp < 0 || rp < 0 || rp < lp {
		return 0 // NULL / None / no key
	}
	n, err := strconv.Atoi(c.Enc[lp+1 : rp])
	if err != nil {
		return 0
	}
	return n
}

// findingAtLeast reports whether the finding with the given id was emitted at
// or above the given severity rank (used to read a vuln verdict back out).
func findingAtLeast(r *report.Result, id string, sev report.Severity) bool {
	for _, f := range r.Findings {
		if f.ID == id {
			return report.ShouldShow(f.Severity, sev)
		}
	}
	return false
}

// gradeSeverity maps a letter grade to the severity testssl reports it at.
func gradeSeverity(grade string) report.Severity {
	switch {
	case strings.HasPrefix(grade, "A"):
		return report.SevOK
	case grade == "B" || grade == "C":
		return report.SevMedium
	case grade == "D" || grade == "E":
		return report.SevHigh
	default: // F, T, M
		return report.SevCritical
	}
}
