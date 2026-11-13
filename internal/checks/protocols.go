package checks

import (
	"fmt"

	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

// Protocols implements run_protocols (testssl.sh L5716): it probes each
// SSL/TLS version and records which are offered. Results are cached for later
// checks. SSLv2 is handled by the dedicated sslv2 path (not yet wired).
func (s *Scanner) Protocols(r *report.Result) {
	// SSLv2 first (its own wire protocol). Offered at all => DROWN-exposed.
	if res, err := tlsx.ProbeSSLv2(s.Target, s.DB.SSLv2Codes()); err == nil && res.Supported {
		s.supported[tlsx.VerSSL20] = true
		add(r, "SSLv2", report.SevCritical,
			fmt.Sprintf("offered (NOT ok), %d ciphers", len(res.Ciphers)), "CVE-2016-0800", "CWE-327")
	} else {
		add(r, "SSLv2", report.SevInfo, "not offered", "", "")
	}

	tlsCand := toTLSX(s.Lists.TLS)
	tls12Cand := toTLSX(s.Lists.TLS12)
	tls13Cand := toTLSX(s.Lists.TLS13)

	type probeDef struct {
		ver      tlsx.Version
		id       string
		ciphers  []tlsx.CipherID
		strict13 bool
	}
	defs := []probeDef{
		{tlsx.VerSSL30, "SSLv3", tlsCand, false},
		{tlsx.VerTLS10, "TLS1", tlsCand, false},
		{tlsx.VerTLS11, "TLS1_1", tlsCand, false},
		{tlsx.VerTLS12, "TLS1_2", tls12Cand, false},
		{tlsx.VerTLS13, "TLS1_3", tls13Cand, true},
	}

	for _, d := range defs {
		var supVers []tlsx.Version
		if d.strict13 {
			supVers = []tlsx.Version{tlsx.VerTLS13}
		}
		res, err := tlsx.Probe(s.Target, d.ver, d.ciphers, supVers)
		offered := false
		switch {
		case err != nil:
			// Connection-level failure for this probe: treat as not offered,
			// but note transient errors at DEBUG.
			add(r, d.id, report.SevInfo, "not offered (probe error: "+err.Error()+")", "", "")
		case res.Rejected:
			add(r, d.id, report.SevInfo, "not offered", "", "")
		case res.Accepted && res.Version == d.ver:
			offered = true
			sev, note := protocolVerdict(d.ver)
			add(r, d.id, sev, "offered"+note, "", "")
		case res.Accepted:
			// Server negotiated a different (lower) version: this version is
			// not offered; the other probe will report the one it picked.
			add(r, d.id, report.SevInfo, "not offered", "", "")
		default:
			add(r, d.id, report.SevInfo, "not offered", "", "")
		}
		s.supported[d.ver] = offered
	}
}

// protocolVerdict returns the severity and annotation for an offered version,
// matching testssl's risk view: SSLv3 HIGH, TLS1.0/1.1 LOW (deprecated),
// TLS1.2/1.3 OK.
func protocolVerdict(v tlsx.Version) (report.Severity, string) {
	switch v {
	case tlsx.VerSSL30:
		return report.SevHigh, " (deprecated, insecure)"
	case tlsx.VerTLS10, tlsx.VerTLS11:
		return report.SevLow, " (deprecated)"
	case tlsx.VerTLS12:
		return report.SevOK, ""
	case tlsx.VerTLS13:
		return report.SevOK, " (final)"
	default:
		return report.SevInfo, ""
	}
}

// Supports reports whether a version was found offered (valid after Protocols
// has run).
func (s *Scanner) Supports(v tlsx.Version) bool { return s.supported[v] }
