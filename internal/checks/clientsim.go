package checks

import (
	_ "embed"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

//go:embed data/client-simulation.txt
var clientSimRaw string

// clientProfile is one simulated client (browser / OS / tool).
type clientProfile struct {
	name     string
	cipherNm []string // OpenSSL cipher names (<=TLS1.2)
	suiteNm  []string // TLS 1.3 ciphersuite names
	lowest   tlsx.Version
	highest  tlsx.Version
	service  string // "HTTP", "ANY", ...
	current  bool
}

var clientProfiles = parseClientProfiles(clientSimRaw)

// fieldRE matches a `  field+=(value)` line from the bash data file.
var fieldRE = regexp.MustCompile(`^\s*([a-zA-Z0-9_]+)\+=\((.*)\)\s*$`)

// parseClientProfiles parses testssl's client-simulation.txt (a bash file of
// positionally-aligned arrays) into client profiles.
func parseClientProfiles(src string) []clientProfile {
	cols := map[string][]string{}
	for _, line := range strings.Split(src, "\n") {
		m := fieldRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		cols[m[1]] = append(cols[m[1]], unquote(m[2]))
	}
	names := cols["names"]
	var out []clientProfile
	for i := range names {
		p := clientProfile{
			name:     names[i],
			cipherNm: splitColon(at(cols["ch_ciphers"], i)),
			suiteNm:  splitColon(at(cols["ciphersuites"], i)),
			lowest:   parseHexVersion(at(cols["lowest_protocol"], i)),
			highest:  parseHexVersion(at(cols["highest_protocol"], i)),
			service:  at(cols["service"], i),
			current:  at(cols["current"], i) == "true",
		}
		out = append(out, p)
	}
	return out
}

// ClientSimulation implements run_client_simulation: for each current client it
// reconstructs a ClientHello from the client's cipher list and version range,
// negotiates, and reports the protocol + cipher the client would get (or "No
// connection"). Applicable to the HTTP service and generic ("ANY") clients.
func (s *Scanner) ClientSimulation(r *report.Result) {
	svc := strings.ToUpper(s.Target.StartTLS)
	if svc == "" {
		svc = "HTTP"
	}
	for _, p := range clientProfiles {
		if !p.current {
			continue
		}
		if p.service != "ANY" && !strings.Contains(strings.ToUpper(p.service), svc) {
			continue
		}
		s.simulateClient(r, p)
	}
}

func (s *Scanner) simulateClient(r *report.Result, p clientProfile) {
	id := "clientsimulation-" + sanitizeID(p.name)
	offer := s.clientCipherList(p)
	if len(offer) == 0 {
		add(r, id, report.SevInfo, p.name+": no mappable ciphers (skipped)", "", "")
		return
	}
	ver, supVers := clientVersionOffer(p)
	if ver == 0 {
		add(r, id, report.SevInfo, p.name+": unsupported protocol range (skipped)", "", "")
		return
	}
	res, err := tlsx.Probe(s.Target, ver, append(offer, scsv), supVers)
	if err != nil || !res.Accepted {
		add(r, id, report.SevInfo, p.name+": No connection", "", "")
		return
	}
	if res.Version < p.lowest || res.Version > p.highest {
		add(r, id, report.SevInfo,
			fmt.Sprintf("%s: No connection (server chose %s, outside client range)", p.name, res.Version), "", "")
		return
	}
	add(r, id, report.SevInfo,
		fmt.Sprintf("%s: %s, %s", p.name, res.Version, s.cipherName(tlsx.CipherID(res.Cipher))), "", "")
}

// clientCipherList translates the client's OpenSSL cipher + TLS1.3 ciphersuite
// names into wire cipher IDs via the cipher DB, preserving order (TLS 1.3
// suites first, as a client lists them in its hello).
func (s *Scanner) clientCipherList(p clientProfile) []tlsx.CipherID {
	var out []tlsx.CipherID
	seen := map[tlsx.CipherID]bool{}
	appendName := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		c := s.DB.ByOpenSSLName(name)
		if c == nil {
			return
		}
		id := tlsx.CipherID(c.Code)
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, n := range p.suiteNm {
		appendName(n)
	}
	// A TLS 1.3-capable client with no explicit ciphersuites still offers the
	// three mandatory TLS 1.3 suites (testssl's pre-baked handshakebytes carry
	// them; its empty `ciphersuites` field just means "the defaults").
	if p.highest >= tlsx.VerTLS13 {
		for _, id := range defaultTLS13Suites {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	for _, n := range p.cipherNm {
		appendName(n)
	}
	return out
}

// defaultTLS13Suites are the three mandatory-to-implement TLS 1.3 cipher suites,
// offered in ChaCha-first order. Among the current profiles only LibreSSL 3.3.6
// has an empty `ciphersuites` field and so falls back to this list, and LibreSSL
// genuinely prefers ChaCha20-Poly1305 first — so on a server that honours client
// ChaCha preference (e.g. Cloudflare) the simulation picks ChaCha, matching
// testssl's pre-baked LibreSSL handshake. On servers that enforce their own TLS
// 1.3 order this list order is irrelevant.
var defaultTLS13Suites = []tlsx.CipherID{
	{0x13, 0x03}, // TLS_CHACHA20_POLY1305_SHA256
	{0x13, 0x02}, // TLS_AES_256_GCM_SHA384
	{0x13, 0x01}, // TLS_AES_128_GCM_SHA256
}

// clientVersionOffer returns the probe's legacy version and, for TLS 1.3-capable
// clients, the supported_versions list spanning the client's range.
func clientVersionOffer(p clientProfile) (tlsx.Version, []tlsx.Version) {
	high := p.highest
	low := p.lowest
	if high < tlsx.VerSSL30 || high > tlsx.VerTLS13 {
		return 0, nil
	}
	if low < tlsx.VerSSL30 {
		low = tlsx.VerSSL30 // clamp SSLv2 clients to our SSLv3 floor
	}
	if high < tlsx.VerTLS13 {
		return high, nil // legacy negotiation, up to the client's max
	}
	var sup []tlsx.Version
	for v := tlsx.VerTLS13; v >= low; v-- {
		sup = append(sup, v)
	}
	return tlsx.VerTLS13, sup
}

// --- small parsing helpers ---

func at(s []string, i int) string {
	if i < len(s) {
		return s[i]
	}
	return ""
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

func splitColon(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ":")
}

// parseHexVersion parses "0x0303" into a tlsx.Version.
func parseHexVersion(s string) tlsx.Version {
	s = strings.TrimPrefix(strings.TrimSpace(s), "0x")
	n, err := strconv.ParseUint(s, 16, 16)
	if err != nil {
		return 0
	}
	return tlsx.Version(n)
}

var idSanitizeRE = regexp.MustCompile(`[^a-zA-Z0-9]+`)

func sanitizeID(name string) string {
	return strings.Trim(idSanitizeRE.ReplaceAllString(strings.ToLower(name), "_"), "_")
}
