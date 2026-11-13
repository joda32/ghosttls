package checks

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"ghosttls/internal/rating"
	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

// Certificate implements the certificate portion of run_server_defaults /
// certificate_info (testssl L10610 / L9462): it retrieves the server's
// certificate chain and reports subject, SANs, validity, key, signature,
// hostname match, OCSP stapling and trust against the five CA stores.
//
// The chain is obtained via crypto/tls (which transparently handles TLS 1.3
// record decryption), then analysed with crypto/x509 — fully pure-Go.
func (s *Scanner) Certificate(r *report.Result) {
	cfg := &tls.Config{
		InsecureSkipVerify: true, // we do our own verification against 5 stores
		ServerName:         s.Target.ServerName,
		MinVersion:         tls.VersionTLS10,
	}
	if s.clientCert != nil {
		cfg.Certificates = []tls.Certificate{*s.clientCert}
	}
	state, ok := s.handshakeTLS(cfg)
	if !ok {
		add(r, "cert", report.SevWarn, "could not retrieve certificate", "", "")
		return
	}
	if len(state.PeerCertificates) == 0 {
		add(r, "cert", report.SevWarn, "server presented no certificate", "", "")
		return
	}
	leaf := state.PeerCertificates[0]
	s.cert.retrieved = true
	s.cert.serials = map[string]bool{strings.ToUpper(leaf.SerialNumber.Text(16)): true}

	// Subject / CN
	add(r, "cert_commonName", report.SevInfo, "CN: "+leaf.Subject.CommonName, "", "")

	// SANs
	if san := formatSANs(leaf); san != "" {
		add(r, "cert_subjectAltName", report.SevInfo, "SAN: "+san, "", "")
	} else {
		add(r, "cert_subjectAltName", report.SevMedium, "No subjectAltName (SAN)", "", "")
	}

	// Issuer
	add(r, "cert_caIssuers", report.SevInfo, "Issuer: "+issuerString(leaf), "", "")

	// Serial
	add(r, "cert_serialNumber", report.SevInfo, "Serial: "+strings.ToUpper(leaf.SerialNumber.Text(16)), "", "")

	// Public key type + size
	keyType, keyBits := keyInfo(leaf)
	keySev := report.SevInfo
	if (keyType == "RSA" && keyBits < 2048) || (keyType == "ECDSA" && keyBits < 256) {
		keySev = report.SevHigh
	}
	add(r, "cert_keySize", keySev, fmt.Sprintf("%s %d bits", keyType, keyBits), "", "")
	s.cert.keyType = ratingKeyType(keyType)
	s.cert.keyBits = keyBits
	s.cert.keys = append(s.cert.keys, rating.KeyInfo{Type: ratingKeyType(keyType), Bits: keyBits})
	if rsaPub, ok := leaf.PublicKey.(*rsa.PublicKey); ok {
		s.cert.rsaN = rsaPub.N
		s.cert.rsaE = rsaPub.E
	}

	// Signature algorithm
	sigSev := report.SevInfo
	sig := leaf.SignatureAlgorithm.String()
	up := strings.ToUpper(sig)
	s.cert.sigSHA1 = strings.Contains(up, "SHA1")
	s.cert.sigMD5 = strings.Contains(up, "MD5") || strings.Contains(up, "MD2")
	if s.cert.sigSHA1 || s.cert.sigMD5 {
		sigSev = report.SevHigh
	}
	add(r, "cert_signatureAlgorithm", sigSev, "Signature algorithm: "+sig, "", "")

	// Validity + expiry
	certValidity(r, leaf)
	now := time.Now()
	s.cert.expired = now.Before(leaf.NotBefore) || now.After(leaf.NotAfter)
	// Self-signed: issuer == subject and the cert verifies its own signature.
	s.cert.selfSigned = leaf.CheckSignatureFrom(leaf) == nil

	// Hostname match
	hostForMatch := s.Target.ServerName
	if err := leaf.VerifyHostname(hostForMatch); err != nil {
		s.cert.hostMismatch = true
		add(r, "cert_hostname", report.SevHigh, "Certificate does NOT match host "+hostForMatch, "", "")
	} else {
		add(r, "cert_hostname", report.SevOK, "Certificate matches host "+hostForMatch, "", "")
	}

	// OCSP stapling
	if len(state.OCSPResponse) > 0 {
		add(r, "OCSP_stapling", report.SevOK, "OCSP stapling offered", "", "")
	} else {
		add(r, "OCSP_stapling", report.SevInfo, "OCSP stapling not offered", "", "")
	}

	// Certificate Transparency, validation level, intermediate validity.
	s.certExtras(r, leaf, state.PeerCertificates[1:])

	// Trust against the five CA stores.
	s.verifyTrust(r, leaf, state.PeerCertificates[1:])

	// A single vhost often serves two leaf certificates — typically an ECDSA
	// and an RSA cert — and the server picks one based on the client's offered
	// cipher/signature algorithms. The handshake above returned whichever the
	// server preferred (usually ECDSA); probe the opposite authentication type
	// to surface the companion cert, which the rating needs for key-exchange
	// scoring (run_server_defaults collects every distinct leaf this way).
	s.collectAltCert(r, leaf)
}

// handshakeTLS performs a TLS handshake with cfg, retrying transient failures,
// and returns the connection state. The STARTTLS path dials + negotiates
// plaintext first, then hands the conn to tls.Client.
func (s *Scanner) handshakeTLS(cfg *tls.Config) (tls.ConnectionState, bool) {
	var state tls.ConnectionState
	for attempt := 0; attempt < 3; attempt++ {
		raw, err := tlsx.DialSTARTTLS(s.Target)
		if err != nil {
			time.Sleep(300 * time.Millisecond)
			continue
		}
		_ = raw.SetDeadline(time.Now().Add(s.Target.Timeout))
		conn := tls.Client(raw, cfg)
		if err := conn.Handshake(); err != nil {
			conn.Close()
			time.Sleep(300 * time.Millisecond)
			continue
		}
		state = conn.ConnectionState()
		conn.Close()
		return state, true
	}
	return state, false
}

// rsaAuthSuites / ecdsaAuthSuites restrict a TLS 1.2 handshake to one
// authentication type, forcing the server to present the matching certificate.
var rsaAuthSuites = []uint16{
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_RSA_WITH_AES_256_CBC_SHA,
}

var ecdsaAuthSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
}

// collectAltCert handshakes once more, forcing the authentication type opposite
// to the primary leaf, and reports a companion certificate if the server
// presents a distinct one. Its key and signature feed the grade.
func (s *Scanner) collectAltCert(r *report.Result, primary *x509.Certificate) {
	var suites []uint16
	switch primary.PublicKey.(type) {
	case *rsa.PublicKey:
		suites = ecdsaAuthSuites // primary is RSA, look for an ECDSA companion
	case *ecdsa.PublicKey, ed25519.PublicKey:
		suites = rsaAuthSuites // primary is EC, look for an RSA companion
	default:
		return
	}
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         s.Target.ServerName,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12, // cipher-suite restriction only bites <=1.2
		CipherSuites:       suites,
	}
	if s.clientCert != nil {
		cfg.Certificates = []tls.Certificate{*s.clientCert}
	}
	state, ok := s.handshakeTLS(cfg)
	if !ok || len(state.PeerCertificates) == 0 {
		return // server offers only the one authentication type
	}
	alt := state.PeerCertificates[0]
	serial := strings.ToUpper(alt.SerialNumber.Text(16))
	if s.cert.serials[serial] {
		return // same cert the server already returned
	}
	s.cert.serials[serial] = true
	s.reportAltCert(r, alt, state.PeerCertificates[1:])
}

// reportAltCert emits the companion certificate's facts (suffixed _2 ids) and
// folds its key and weak-signature flags into the grade inputs.
func (s *Scanner) reportAltCert(r *report.Result, alt *x509.Certificate, chain []*x509.Certificate) {
	keyType, keyBits := keyInfo(alt)
	add(r, "cert_keySize_2", report.SevInfo, fmt.Sprintf("second certificate: %s %d bits", keyType, keyBits), "", "")
	add(r, "cert_signatureAlgorithm_2", report.SevInfo, "second certificate signature algorithm: "+alt.SignatureAlgorithm.String(), "", "")
	add(r, "cert_serialNumber_2", report.SevInfo, "second certificate serial: "+strings.ToUpper(alt.SerialNumber.Text(16)), "", "")
	add(r, "cert_caIssuers_2", report.SevInfo, "second certificate issuer: "+issuerString(alt), "", "")

	s.cert.keys = append(s.cert.keys, rating.KeyInfo{Type: ratingKeyType(keyType), Bits: keyBits})
	up := strings.ToUpper(alt.SignatureAlgorithm.String())
	if strings.Contains(up, "SHA1") {
		s.cert.sigSHA1 = true
	}
	if strings.Contains(up, "MD5") || strings.Contains(up, "MD2") {
		s.cert.sigMD5 = true
	}
	// Trust for the companion cert, reported under its own id.
	inter := x509.NewCertPool()
	for _, c := range chain {
		inter.AddCert(c)
	}
	var trusted, failed []string
	for _, store := range s.Stores {
		_, err := alt.Verify(x509.VerifyOptions{Roots: store.Pool, Intermediates: inter, CurrentTime: time.Now()})
		if err == nil {
			trusted = append(trusted, store.Name)
		} else {
			failed = append(failed, store.Name)
		}
	}
	if len(failed) == 0 {
		add(r, "cert_chain_of_trust_2", report.SevOK,
			"second certificate: passed. Trusted by all stores ("+strings.Join(trusted, " ")+")", "", "")
	} else if len(trusted) == 0 {
		add(r, "cert_chain_of_trust_2", report.SevCritical,
			"second certificate: failed. Not trusted by any store", "", "")
		s.cert.trusted = false // an untrusted companion cert taints the host's trust
	} else {
		add(r, "cert_chain_of_trust_2", report.SevHigh,
			"second certificate: partially trusted. OK: "+strings.Join(trusted, " ")+"; failed: "+strings.Join(failed, " "), "", "")
	}
}

// verifyTrust runs x509.Verify against each CA store, mirroring testssl's
// determine_trust loop.
func (s *Scanner) verifyTrust(r *report.Result, leaf *x509.Certificate, chain []*x509.Certificate) {
	inter := x509.NewCertPool()
	for _, c := range chain {
		inter.AddCert(c)
	}
	var trusted, failed []string
	for _, store := range s.Stores {
		_, err := leaf.Verify(x509.VerifyOptions{
			Roots:         store.Pool,
			Intermediates: inter,
			CurrentTime:   time.Now(),
		})
		if err == nil {
			trusted = append(trusted, store.Name)
			if strings.EqualFold(store.Name, "Mozilla") {
				s.cert.trusted = true
			}
		} else {
			failed = append(failed, store.Name)
		}
	}
	switch {
	case len(failed) == 0:
		add(r, "cert_chain_of_trust", report.SevOK,
			"passed. Trusted by all stores ("+strings.Join(trusted, " ")+")", "", "")
	case len(trusted) == 0:
		add(r, "cert_chain_of_trust", report.SevCritical,
			"failed. Not trusted by any store ("+strings.Join(failed, " ")+")", "", "")
	default:
		add(r, "cert_chain_of_trust", report.SevHigh,
			"partially trusted. OK: "+strings.Join(trusted, " ")+"; failed: "+strings.Join(failed, " "), "", "")
	}
}

func certValidity(r *report.Result, leaf *x509.Certificate) {
	now := time.Now()
	add(r, "cert_notBefore", report.SevInfo, "Not valid before: "+leaf.NotBefore.UTC().Format(time.RFC3339), "", "")
	switch {
	case now.Before(leaf.NotBefore):
		add(r, "cert_notAfter", report.SevCritical, "Certificate not yet valid (starts "+leaf.NotBefore.UTC().Format(time.RFC3339)+")", "", "")
	case now.After(leaf.NotAfter):
		add(r, "cert_notAfter", report.SevCritical, "Certificate EXPIRED on "+leaf.NotAfter.UTC().Format(time.RFC3339), "", "")
	default:
		days := int(leaf.NotAfter.Sub(now).Hours() / 24)
		sev := report.SevOK
		if days < 30 {
			sev = report.SevMedium
		}
		add(r, "cert_notAfter", sev, fmt.Sprintf("Valid until %s (%d days)", leaf.NotAfter.UTC().Format(time.RFC3339), days), "", "")
	}
}

// --- helpers ---

func formatSANs(c *x509.Certificate) string {
	var parts []string
	for _, d := range c.DNSNames {
		parts = append(parts, d)
	}
	for _, ip := range c.IPAddresses {
		parts = append(parts, ip.String())
	}
	for _, e := range c.EmailAddresses {
		parts = append(parts, e)
	}
	for _, u := range c.URIs {
		parts = append(parts, u.String())
	}
	return strings.Join(parts, " ")
}

func issuerString(c *x509.Certificate) string {
	i := c.Issuer
	var b []string
	if i.CommonName != "" {
		b = append(b, "CN="+i.CommonName)
	}
	if len(i.Organization) > 0 {
		b = append(b, "O="+i.Organization[0])
	}
	if len(i.Country) > 0 {
		b = append(b, "C="+i.Country[0])
	}
	return strings.Join(b, ", ")
}

// ratingKeyType maps crypto/x509's key-algorithm name to the short type the
// rating engine's key-exchange scoring expects.
func ratingKeyType(keyType string) string {
	switch keyType {
	case "ECDSA":
		return "EC"
	case "Ed25519":
		return "EdDSA"
	default:
		return keyType // RSA, DSA, ...
	}
}

func keyInfo(c *x509.Certificate) (string, int) {
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return c.PublicKeyAlgorithm.String(), 0
	}
}
