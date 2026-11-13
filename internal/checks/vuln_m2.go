package checks

import (
	"bufio"
	"bytes"
	_ "embed"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"ghosttls/internal/rating"
	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

//go:embed data/common-primes.txt
var commonPrimesRaw []byte

// commonPrimes maps an uppercase-hex DH prime modulus to its known group name.
var commonPrimes = loadCommonPrimes()

func loadCommonPrimes() map[string]string {
	m := map[string]string{}
	name := ""
	sc := bufio.NewScanner(bytes.NewReader(commonPrimesRaw))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			// A `# "name"` line names the prime that follows.
			if i := strings.Index(line, "\""); i >= 0 {
				if j := strings.LastIndex(line, "\""); j > i {
					name = line[i+1 : j]
				}
			}
			continue
		}
		m[strings.ToUpper(line)] = name
	}
	return m
}

// dheProbeTarget returns the best <=TLS1.2 version for DHE/RSA socket probes.
func (s *Scanner) dheProbeTarget() (tlsx.Version, bool) {
	for _, v := range []tlsx.Version{tlsx.VerTLS12, tlsx.VerTLS11, tlsx.VerTLS10, tlsx.VerSSL30} {
		if s.supported[v] {
			return v, true
		}
	}
	return 0, false
}

// exportDHCiphers are the four DH_EXPORT suites; negotiating any means Logjam.
var exportDHCiphers = []tlsx.CipherID{
	{0x00, 0x63}, {0x00, 0x65}, {0x00, 0x14}, {0x00, 0x11},
}

// allDHCiphers is testssl's full ephemeral-DH candidate list (93 suites), used
// to force a DHE handshake so the DH prime can be inspected.
var allDHCiphers = []tlsx.CipherID{
	{0xcc, 0x15}, {0x00, 0xb3}, {0x00, 0x91}, {0xc0, 0x97}, {0x00, 0xa3}, {0x00, 0x9f},
	{0xcc, 0xaa}, {0xc0, 0xa3}, {0xc0, 0x9f}, {0x00, 0x6b}, {0x00, 0x6a}, {0x00, 0x39},
	{0x00, 0x38}, {0x00, 0xc4}, {0x00, 0xc3}, {0x00, 0x88}, {0x00, 0x87}, {0x00, 0xa7},
	{0x00, 0x6d}, {0x00, 0x3a}, {0x00, 0xc5}, {0x00, 0x89}, {0x00, 0xab}, {0xcc, 0xad},
	{0xc0, 0xa7}, {0xc0, 0x43}, {0xc0, 0x45}, {0xc0, 0x47}, {0xc0, 0x53}, {0xc0, 0x57},
	{0xc0, 0x5b}, {0xc0, 0x67}, {0xc0, 0x6d}, {0xc0, 0x7d}, {0xc0, 0x81}, {0xc0, 0x85},
	{0xc0, 0x91}, {0x00, 0xa2}, {0x00, 0x9e}, {0xc0, 0xa2}, {0xc0, 0x9e}, {0x00, 0xaa},
	{0xc0, 0xa6}, {0x00, 0x67}, {0x00, 0x40}, {0x00, 0x33}, {0x00, 0x32}, {0x00, 0xbe},
	{0x00, 0xbd}, {0x00, 0x9a}, {0x00, 0x99}, {0x00, 0x45}, {0x00, 0x44}, {0x00, 0xa6},
	{0x00, 0x6c}, {0x00, 0x34}, {0x00, 0xbf}, {0x00, 0x9b}, {0x00, 0x46}, {0x00, 0xb2},
	{0x00, 0x90}, {0xc0, 0x96}, {0xc0, 0x42}, {0xc0, 0x44}, {0xc0, 0x46}, {0xc0, 0x52},
	{0xc0, 0x56}, {0xc0, 0x5a}, {0xc0, 0x66}, {0xc0, 0x6c}, {0xc0, 0x7c}, {0xc0, 0x80},
	{0xc0, 0x84}, {0xc0, 0x90}, {0x00, 0x66}, {0x00, 0x18}, {0x00, 0x8e}, {0x00, 0x16},
	{0x00, 0x13}, {0x00, 0x1b}, {0x00, 0x8f}, {0x00, 0x63}, {0x00, 0x15}, {0x00, 0x12},
	{0x00, 0x1a}, {0x00, 0x65}, {0x00, 0x14}, {0x00, 0x11}, {0x00, 0x19}, {0x00, 0x17},
	{0x00, 0xb5}, {0x00, 0xb4}, {0x00, 0x2d},
}

// rsaKxCiphers are the non-PSK RSA key-transport suites ROBOT targets.
var rsaKxCiphers = []tlsx.CipherID{
	{0x00, 0x9d}, {0xc0, 0xa1}, {0xc0, 0x9d}, {0x00, 0x3d}, {0x00, 0x35}, {0x00, 0xc0},
	{0x00, 0x84}, {0xc0, 0x3d}, {0xc0, 0x51}, {0xc0, 0x7b}, {0xff, 0x00}, {0xff, 0x01},
	{0xff, 0x02}, {0xff, 0x03}, {0xc0, 0xa0}, {0xc0, 0x9c}, {0x00, 0x9c}, {0x00, 0x3c},
	{0x00, 0x2f}, {0x00, 0xba}, {0x00, 0x96}, {0x00, 0x41}, {0x00, 0x07}, {0xc0, 0x3c},
	{0xc0, 0x50}, {0xc0, 0x7a}, {0x00, 0x05}, {0x00, 0x04}, {0x00, 0x0a}, {0xfe, 0xff},
	{0xff, 0xe0}, {0x00, 0x62}, {0x00, 0x09}, {0x00, 0x61}, {0xfe, 0xfe}, {0xff, 0xe1},
	{0x00, 0x64}, {0x00, 0x60}, {0x00, 0x08}, {0x00, 0x06}, {0x00, 0x03}, {0x00, 0x3b},
	{0x00, 0x02}, {0x00, 0x01},
}

// vulnLogjamDHParams offers DHE ciphers, recovers the server's DH prime and
// flags weak (<=1024-bit) or known-common primes. It complements the derived
// export-DH check in vulnLogjam (which uses the enumerated ciphers).
func (s *Scanner) vulnLogjamDHParams(r *report.Result) {
	ver, ok := s.dheProbeTarget()
	if !ok {
		return
	}
	res, err := tlsx.ProbeDHParams(s.Target, ver, append(withoutSCSV(allDHCiphers), scsv))
	if err != nil || !res.Negotiated {
		return
	}
	// The ephemeral DH prime size participates in the key-exchange grade.
	if res.PrimeBits > 0 {
		s.addKey(rating.KeyInfo{Type: "DH", Bits: res.PrimeBits})
	}
	name, common := commonPrimes[res.PrimeHex]
	switch {
	case res.PrimeBits < 1024:
		sev := report.SevHigh
		if res.PrimeBits <= 768 {
			sev = report.SevCritical
		}
		msg := fmt.Sprintf("VULNERABLE -- server uses a %d-bit DH prime", res.PrimeBits)
		if common {
			msg += " (common prime: " + name + ")"
		}
		add(r, "LOGJAM-common_primes", sev, msg, "CVE-2015-4000", "CWE-310")
	case common:
		add(r, "LOGJAM-common_primes", report.SevMedium,
			fmt.Sprintf("server uses a common %d-bit DH prime (%s)", res.PrimeBits, name),
			"CVE-2015-4000", "CWE-310")
	default:
		add(r, "LOGJAM-common_primes", report.SevOK,
			fmt.Sprintf("no common DH prime; %d-bit group", res.PrimeBits), "CVE-2015-4000", "CWE-310")
	}
}

// vulnTicketbleed implements run_ticketbleed (CVE-2016-9244). It is applicable
// only to direct (non-STARTTLS) HTTPS.
func (s *Scanner) vulnTicketbleed(r *report.Result) {
	if s.Target.StartTLS != "" {
		return
	}
	res, err := tlsx.ProbeTicketbleed(s.Target)
	if err != nil {
		return
	}
	switch {
	case !res.HasTicket:
		add(r, "ticketbleed", report.SevOK, "not vulnerable (no session ticket extension)", "CVE-2016-9244", "CWE-200")
	case res.Vulnerable:
		add(r, "ticketbleed", report.SevCritical, "VULNERABLE -- server leaks memory in session ticket handling", "CVE-2016-9244", "CWE-200")
	default:
		add(r, "ticketbleed", report.SevOK, "not vulnerable", "CVE-2016-9244", "CWE-200")
	}
}

// vulnROBOT implements run_robot (Bleichenbacher oracle). It needs an RSA leaf
// certificate and a server that negotiates RSA key transport.
func (s *Scanner) vulnROBOT(r *report.Result) {
	const cveNA = "CVE-2017-13099"
	ver, ok := s.dheProbeTarget()
	if !ok {
		return
	}
	if s.cert.rsaN == nil {
		add(r, "ROBOT", report.SevOK, "not vulnerable (no RSA certificate / key transport)", cveNA, "CWE-203")
		return
	}
	verdict, err := tlsx.ProbeROBOT(s.Target, ver, append(withoutSCSV(rsaKxCiphers), scsv), s.cert.rsaN, s.cert.rsaE)
	if err != nil {
		return
	}
	const cve = "CVE-2017-13099"
	switch verdict {
	case tlsx.RobotNotApplicable:
		add(r, "ROBOT", report.SevOK, "not vulnerable (no RSA key-transport cipher offered)", cve, "CWE-203")
	case tlsx.RobotNotVulnerable:
		add(r, "ROBOT", report.SevOK, "not vulnerable", cve, "CWE-203")
	case tlsx.RobotWeak:
		add(r, "ROBOT", report.SevMedium, "VULNERABLE -- but the attack would be slow (weakly vulnerable)", cve, "CWE-203")
	case tlsx.RobotVulnerable:
		add(r, "ROBOT", report.SevCritical, "VULNERABLE -- Bleichenbacher padding oracle", cve, "CWE-203")
	}
}

// vulnOpossum implements run_opossum (CVE-2025-49812). The attack abuses a
// cleartext-to-TLS protocol upgrade, so the probe opens a plaintext connection
// to port 80 and sends an HTTP request advertising `Upgrade: TLS/1.0`. A server
// that echoes an `Upgrade: TLS` response header is vulnerable. HTTP service only.
func (s *Scanner) vulnOpossum(r *report.Result) {
	const cve, cwe = "CVE-2025-49812", "CWE-287"
	if s.Target.StartTLS != "" {
		return
	}
	host, _, err := net.SplitHostPort(s.Target.Addr)
	if err != nil {
		host = s.Target.Addr
	}
	timeout := s.Target.Timeout
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, "80"), timeout)
	if err != nil {
		add(r, "opossum", report.SevOK, "likely not vulnerable (cleartext port 80 unreachable)", cve, cwe)
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := "HEAD / HTTP/1.1\r\nHost: " + s.Target.ServerName +
		"\r\nUser-Agent: ghosttls\r\nAccept: */*\r\nUpgrade: TLS/1.0\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		add(r, "opossum", report.SevOK, "likely not vulnerable (port 80 write failed)", cve, cwe)
		return
	}
	buf, _ := io.ReadAll(io.LimitReader(conn, 8192))
	// Look for an Upgrade: TLS response header (case-insensitive).
	low := strings.ToLower(string(buf))
	if strings.Contains(low, "upgrade: tls") || strings.Contains(low, "upgrade:tls") {
		add(r, "opossum", report.SevCritical, "VULNERABLE -- server honours cleartext Upgrade: TLS", cve, cwe)
		return
	}
	add(r, "opossum", report.SevOK, "not vulnerable", cve, cwe)
}

// vulnClientReneg implements the client-initiated renegotiation check
// (CVE-2011-1473). TLS 1.3 removed renegotiation, so a 1.3-only server is immune.
// Otherwise ghosttls drives a real TLS 1.2 ECDHE+AES-GCM handshake and sends a
// renegotiation ClientHello inside the session (tlsx.ProbeClientReneg): a server
// that answers with a ServerHello honours client renegotiation and is exposed to
// the DoS; one that refuses (alert or drop) is safe.
func (s *Scanner) vulnClientReneg(r *report.Result) {
	const cve, cwe = "CVE-2011-1473", "CWE-310"
	tls13Only := s.supported[tlsx.VerTLS13] &&
		!s.supported[tlsx.VerTLS12] && !s.supported[tlsx.VerTLS11] &&
		!s.supported[tlsx.VerTLS10] && !s.supported[tlsx.VerSSL30]
	if tls13Only {
		add(r, "secure_client_renego", report.SevOK, "not vulnerable (TLS 1.3 only, no renegotiation)", cve, cwe)
		return
	}
	verdict, err := tlsx.ProbeClientReneg(s.Target)
	if err != nil {
		return
	}
	switch verdict {
	case tlsx.RenegAccepted:
		add(r, "secure_client_renego", report.SevHigh,
			"VULNERABLE -- server accepts client-initiated renegotiation (DoS exposure)", cve, cwe)
	case tlsx.RenegRefused:
		add(r, "secure_client_renego", report.SevOK, "not vulnerable (client-initiated renegotiation refused)", cve, cwe)
	default:
		add(r, "secure_client_renego", report.SevInfo,
			"not tested (no ECDHE+AES-GCM path available for the active probe)", cve, cwe)
	}
}
