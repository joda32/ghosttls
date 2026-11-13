package checks

import (
	"crypto/tls"
	"time"

	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

// injectedCommand is a benign protocol command used to probe for STARTTLS
// command injection: a vulnerable server buffers plaintext received after its
// STARTTLS acceptance and replays it inside the encrypted session.
func injectedCommand(proto string) string {
	switch proto {
	case "smtp", "lmtp":
		return "NOOP\r\n"
	case "imap":
		return "b001 NOOP\r\n"
	case "pop3":
		return "NOOP\r\n"
	default:
		return "NOOP\r\n"
	}
}

// StartTLSInjection implements run_starttls_injection: after the plaintext
// STARTTLS negotiation completes, it injects a plaintext command *before* the
// TLS handshake. A conforming server discards any buffered pre-TLS data; a
// vulnerable one processes the injected command inside the TLS session and
// returns a response unprompted (plaintext command injection, CVE-2021-3618 and
// the Nov-2020 STARTTLS injection class). Applies only to STARTTLS services.
func (s *Scanner) StartTLSInjection(r *report.Result) {
	const id = "starttls_injection"
	if s.Target.StartTLS == "" {
		add(r, id, report.SevInfo, "not applicable (direct TLS, not a STARTTLS service)", "", "")
		return
	}
	raw, err := tlsx.DialSTARTTLS(s.Target)
	if err != nil {
		return
	}
	defer raw.Close()
	// Inject a plaintext command after the server's STARTTLS acceptance but
	// before the ClientHello. A spec-conforming server drops this buffer.
	if _, err := raw.Write([]byte(injectedCommand(s.Target.StartTLS))); err != nil {
		return
	}
	cfg := &tls.Config{InsecureSkipVerify: true, ServerName: s.Target.ServerName, MinVersion: tls.VersionTLS10}
	if s.clientCert != nil {
		cfg.Certificates = []tls.Certificate{*s.clientCert}
	}
	conn := tls.Client(raw, cfg)
	_ = raw.SetDeadline(time.Now().Add(s.Target.Timeout))
	if err := conn.Handshake(); err != nil {
		return
	}
	// Without sending anything inside TLS, see whether the server volunteers a
	// response — that response can only be to the injected plaintext command.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	if n > 0 {
		add(r, id, report.SevHigh,
			"VULNERABLE -- server processed a plaintext command injected before the TLS handshake", "CVE-2021-3618", "CWE-74")
		return
	}
	add(r, id, report.SevOK, "not vulnerable -- pre-TLS plaintext buffer is discarded", "CVE-2021-3618", "CWE-74")
}
