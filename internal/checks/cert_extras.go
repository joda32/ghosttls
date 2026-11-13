package checks

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

// sctExtensionOID is the Signed Certificate Timestamp List extension (RFC 6962),
// whose presence in a leaf proves Certificate Transparency logging.
var sctExtensionOID = []int{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

// CA/Browser Forum reserved certificate-policy OIDs that encode the validation
// level of a publicly-trusted certificate.
const (
	oidEV = "2.23.140.1.1"
	oidDV = "2.23.140.1.2.1"
	oidOV = "2.23.140.1.2.2"
	oidIV = "2.23.140.1.2.3"
)

// certExtras reports the certificate facts beyond the core fields: Certificate
// Transparency (SCT), the CA/Browser Forum validation level (DV/OV/IV/EV) and
// each intermediate's expiry. Called from Certificate() with the chain in hand.
func (s *Scanner) certExtras(r *report.Result, leaf *x509.Certificate, chain []*x509.Certificate) {
	// Certificate Transparency: an embedded SCT list extension.
	ct := false
	for _, e := range leaf.Extensions {
		if e.Id.String() == "1.3.6.1.4.1.11129.2.4.2" {
			ct = true
			break
		}
	}
	if ct {
		add(r, "certificate_transparency", report.SevInfo, "yes (certificate extension)", "", "")
	} else {
		add(r, "certificate_transparency", report.SevInfo, "no (no embedded SCT)", "", "")
	}

	// Validation level from the CA/B Forum policy OIDs.
	policies := policyOIDStrings(leaf)
	switch {
	case policies[oidEV]:
		add(r, "cert_validationLevel", report.SevOK, "Extended Validation (EV) certificate", "", "")
	case policies[oidOV]:
		add(r, "cert_validationLevel", report.SevInfo, "Organization Validation (OV) certificate", "", "")
	case policies[oidIV]:
		add(r, "cert_validationLevel", report.SevInfo, "Individual Validation (IV) certificate", "", "")
	case policies[oidDV]:
		add(r, "cert_validationLevel", report.SevInfo, "Domain Validation (DV) certificate", "", "")
	}

	// Intermediate certificate validity (skip the leaf; skip any self-signed root).
	var inters []string
	for _, c := range chain {
		if isSelfSigned(c) {
			continue
		}
		cn := c.Subject.CommonName
		if cn == "" {
			cn = "(no CN)"
		}
		inters = append(inters, fmt.Sprintf("%s valid until %s", cn, c.NotAfter.UTC().Format("2006-01-02")))
	}
	if len(inters) > 0 {
		add(r, "intermediate_cert_validity", report.SevInfo, strings.Join(inters, "; "), "", "")
	}
}

// policyOIDStrings returns the set of certificate-policy OID strings on a leaf,
// reading both the modern Policies field and the legacy PolicyIdentifiers.
func policyOIDStrings(leaf *x509.Certificate) map[string]bool {
	out := map[string]bool{}
	for _, p := range leaf.PolicyIdentifiers {
		out[p.String()] = true
	}
	for _, p := range leaf.Policies {
		out[p.String()] = true
	}
	return out
}

func isSelfSigned(c *x509.Certificate) bool {
	return c.CheckSignatureFrom(c) == nil
}

// sigAlgCandidate is one signature_algorithms value with its testssl-style name.
type sigAlgCandidate struct {
	code uint16
	name string
}

var sigAlgCandidates = []sigAlgCandidate{
	{0x0804, "RSA-PSS-RSAE+SHA256"},
	{0x0805, "RSA-PSS-RSAE+SHA384"},
	{0x0806, "RSA-PSS-RSAE+SHA512"},
	{0x0401, "RSA+SHA256"},
	{0x0501, "RSA+SHA384"},
	{0x0601, "RSA+SHA512"},
	{0x0403, "ECDSA+SHA256"},
	{0x0503, "ECDSA+SHA384"},
	{0x0603, "ECDSA+SHA512"},
	{0x0201, "RSA+SHA1"},
	{0x0203, "ECDSA+SHA1"},
}

// ServerDefaults reports server-hello defaults beyond the certificate: the
// signature algorithms the server can use (run_server_defaults sig_algs) and
// whether it supports session resumption. It runs its own probes so it is
// independent of Certificate().
func (s *Scanner) ServerDefaults(r *report.Result) {
	s.sigAlgsOffered(r)
	s.sessionResumption(r)
}

// sigAlgsOffered enumerates the server's supported signature algorithms by
// offering each one alone and seeing whether the handshake proceeds.
func (s *Scanner) sigAlgsOffered(r *report.Result) {
	var ver tlsx.Version
	var sup []tlsx.Version
	switch {
	case s.supported[tlsx.VerTLS12]:
		ver = tlsx.VerTLS12
	case s.supported[tlsx.VerTLS13]:
		ver, sup = tlsx.VerTLS13, []tlsx.Version{tlsx.VerTLS13}
	default:
		return
	}
	cipherList := append(s.ecdheCiphers(ver), scsv)
	var offered []string
	for _, sa := range sigAlgCandidates {
		ok, err := tlsx.ProbeSigAlg(s.Target, ver, sa.code, cipherList, sup)
		if err == nil && ok {
			offered = append(offered, sa.name)
		}
	}
	if len(offered) > 0 {
		add(r, "cert_sigAlgs", report.SevInfo, "signature algorithms offered: "+strings.Join(offered, " "), "", "")
	}
}

// sessionResumption performs two handshakes sharing a client session cache and
// reports whether the server resumed the second (ticket-based resumption).
//
// The probe runs at TLS 1.2 whenever the server supports it: there the
// NewSessionTicket is delivered inside the handshake flight, so crypto/tls has
// it cached by the time Handshake() returns and the second connection resumes
// deterministically. This mirrors testssl, which tests resumption over TLS 1.2.
// Some TLS 1.3 servers (e.g. behind Cloudflare) only emit the 1.3 ticket lazily
// after application data, which a passive probe cannot trigger — so a 1.3-only
// server gets a best-effort drain and may under-report.
func (s *Scanner) sessionResumption(r *report.Result) {
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         s.Target.ServerName,
		ClientSessionCache: tls.NewLRUClientSessionCache(4),
	}
	drain := false
	if s.supported[tlsx.VerTLS12] {
		cfg.MaxVersion = tls.VersionTLS12
	} else {
		drain = true // TLS 1.3-only: try to pick up the post-handshake ticket
	}
	if s.clientCert != nil {
		cfg.Certificates = []tls.Certificate{*s.clientCert}
	}
	// First handshake: populate the cache.
	if !s.primeSession(cfg, drain) {
		return
	}
	// Second handshake: did it resume?
	raw, err := tlsx.DialSTARTTLS(s.Target)
	if err != nil {
		return
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(s.Target.Timeout))
	conn := tls.Client(raw, cfg)
	if err := conn.Handshake(); err != nil {
		return
	}
	resumed := conn.ConnectionState().DidResume
	conn.Close()
	if resumed {
		add(r, "sessionresumption_ticket", report.SevInfo, "Session resumption supported (tickets)", "", "")
	} else {
		add(r, "sessionresumption_ticket", report.SevInfo, "no session resumption (tickets)", "", "")
	}
}

// primeSession runs one crypto/tls handshake with cfg (populating its session
// cache) and reports success. When drain is set it briefly reads afterwards so
// crypto/tls processes a post-handshake NewSessionTicket (TLS 1.3).
func (s *Scanner) primeSession(cfg *tls.Config, drain bool) bool {
	raw, err := tlsx.DialSTARTTLS(s.Target)
	if err != nil {
		return false
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(s.Target.Timeout))
	conn := tls.Client(raw, cfg)
	if err := conn.Handshake(); err != nil {
		return false
	}
	if drain {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var buf [512]byte
		_, _ = conn.Read(buf[:])
	}
	conn.Close()
	return true
}
