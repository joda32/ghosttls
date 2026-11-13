package checks

import (
	"crypto/tls"
	"strings"
	"time"

	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

// alpnCandidates are the application protocols we probe for, in a sensible
// order. h2 is the one that matters for HTTP/2.
var alpnCandidates = []string{"h2", "http/1.1", "spdy/3.1", "http/1.0", "h2-16", "h2-15"}

// ALPN implements run_alpn and run_npn. It is applicable only to the HTTP
// service (not STARTTLS).
func (s *Scanner) ALPN(r *report.Result) {
	if s.Target.StartTLS != "" {
		return
	}
	var offered []string
	for _, proto := range alpnCandidates {
		if s.alpnNegotiate(proto) {
			offered = append(offered, proto)
		}
	}
	if len(offered) == 0 {
		add(r, "ALPN", report.SevInfo, "not offered", "", "")
	} else {
		sev := report.SevInfo
		if contains(offered, "h2") {
			sev = report.SevOK // HTTP/2 brings security/performance benefits
		}
		add(r, "ALPN", sev, "offered: "+strings.Join(offered, " "), "", "")
	}
	s.npn(r)
}

// alpnNegotiate connects offering a single ALPN protocol and reports whether the
// server selected it. It uses crypto/tls so TLS 1.3 (where ALPN is in the
// encrypted EncryptedExtensions) is handled transparently.
func (s *Scanner) alpnNegotiate(proto string) bool {
	raw, err := tlsx.DialSTARTTLS(s.Target)
	if err != nil {
		return false
	}
	defer raw.Close()
	timeout := s.Target.Timeout
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	_ = raw.SetDeadline(time.Now().Add(timeout))
	conn := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         s.Target.ServerName,
		NextProtos:         []string{proto},
		MinVersion:         tls.VersionTLS10,
	})
	if err := conn.Handshake(); err != nil {
		return false
	}
	neg := conn.ConnectionState().NegotiatedProtocol
	return neg == proto
}

// npn implements run_npn: a presence check for the obsolete NPN/SPDY extension.
func (s *Scanner) npn(r *report.Result) {
	ver, cand, ok := s.legacyTarget()
	if !ok {
		add(r, "NPN", report.SevInfo, "not offered", "", "")
		return
	}
	offered, err := tlsx.ProbeNPN(s.Target, ver, append(withoutSCSV(cand), scsv))
	if err != nil || !offered {
		add(r, "NPN", report.SevInfo, "not offered", "", "")
		return
	}
	add(r, "NPN", report.SevInfo, "offered (NPN/SPDY, obsolete)", "", "")
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
