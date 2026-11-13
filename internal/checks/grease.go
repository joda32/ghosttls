package checks

import (
	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

// GREASE implements a subset of run_grease (testssl.sh): it sends a ClientHello
// seeded with RFC 8701 GREASE values and checks the server negotiates normally.
// GREASE-intolerant servers (which reject reserved values instead of ignoring
// them) break forward compatibility and modern browsers.
func (s *Scanner) GREASE(r *report.Result) {
	var ver tlsx.Version
	var cand []tlsx.CipherID
	var sup []tlsx.Version
	switch {
	case s.supported[tlsx.VerTLS13]:
		ver, cand, sup = tlsx.VerTLS13, toTLSX(s.Lists.TLS13), []tlsx.Version{tlsx.VerTLS13, tlsx.VerTLS12}
	case s.supported[tlsx.VerTLS12]:
		ver, cand = tlsx.VerTLS12, toTLSX(s.Lists.TLS12)
	case s.supported[tlsx.VerTLS11]:
		ver, cand = tlsx.VerTLS11, toTLSX(s.Lists.TLS)
	case s.supported[tlsx.VerTLS10]:
		ver, cand = tlsx.VerTLS10, toTLSX(s.Lists.TLS)
	default:
		return
	}
	tolerant, accepted, err := tlsx.ProbeGREASE(s.Target, ver, append(withoutSCSV(cand), scsv), sup)
	if err != nil {
		return
	}
	switch {
	case tolerant:
		add(r, "GREASE", report.SevOK, "Server tolerates RFC 8701 GREASE values", "", "")
	case !accepted:
		add(r, "GREASE", report.SevMedium,
			"Server is GREASE-intolerant: it rejects ClientHellos carrying reserved RFC 8701 values", "", "CWE-20")
	default:
		add(r, "GREASE", report.SevMedium,
			"Server mishandles GREASE: it echoed a reserved RFC 8701 value in its ServerHello", "", "CWE-20")
	}
}
