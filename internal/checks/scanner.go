// Package checks implements ghosttls's scan checks (the run_* functions of
// testssl.sh). Each check appends findings to a *report.Result.
//
// Milestone 1 covers protocol support, cipher enumeration and certificate
// analysis.
package checks

import (
	"crypto/tls"
	"math/big"
	"net/http"
	"sync"

	"ghosttls/internal/certs"
	"ghosttls/internal/ciphers"
	"ghosttls/internal/rating"
	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

// Scanner holds the loaded reference data and target, and caches probe results
// so later checks reuse earlier ones (mirroring testssl's global caches).
type Scanner struct {
	DB     *ciphers.DB
	Lists  *ciphers.Lists
	Stores certs.Stores
	Target tlsx.Target

	// cached protocol support, filled by Protocols().
	supported map[tlsx.Version]bool
	// cached per-protocol accepted ciphers, filled by Ciphers().
	offered map[tlsx.Version][]ciphers.ID
	// cached certificate facts, filled by Certificate(), consumed by Rating().
	cert certFacts
	// cached HTTP response, filled by HTTP(), consumed by the header checks.
	http httpState
	// grade caps/warnings contributed by non-core checks (e.g. HTTP headers),
	// consumed by Rating().
	extraCaps     []rating.Cap
	extraWarnings []string
	// ephemeral key-exchange keys (weakest ECDHE curve, DHE prime) for the
	// rating's key-exchange score, filled by Curves() and the Logjam DH probe.
	extraKeys []rating.KeyInfo
	// clientCert, when set, is presented for mutual-TLS servers by the
	// crypto/tls handshakes (certificate retrieval, HTTP, STARTTLS injection).
	clientCert *tls.Certificate

	// mu guards the shared result-feeding slices above when checks run
	// concurrently (extraKeys/extraWarnings/extraCaps).
	mu sync.Mutex
}

// UseClientCert sets the client certificate presented to mutual-TLS servers.
func (s *Scanner) UseClientCert(cert *tls.Certificate) { s.clientCert = cert }

// addKey records an ephemeral key-exchange key for the rating (thread-safe).
func (s *Scanner) addKey(k rating.KeyInfo) {
	s.mu.Lock()
	s.extraKeys = append(s.extraKeys, k)
	s.mu.Unlock()
}

// httpState caches the single HTTP response the header checks share.
type httpState struct {
	fetched bool
	ok      bool
	status  int
	header  http.Header
}

// certFacts holds the structured certificate outcome the rating engine needs.
type certFacts struct {
	retrieved    bool
	keyType      string // "RSA", "EC", "EdDSA", ...
	keyBits      int
	sigSHA1      bool
	sigMD5       bool
	trusted      bool // verified by the Mozilla store
	expired      bool
	selfSigned   bool
	hostMismatch bool
	rsaN         *big.Int         // RSA modulus (nil unless an RSA leaf), for the ROBOT probe
	rsaE         int              // RSA public exponent
	keys         []rating.KeyInfo // every retrieved leaf's key, for key-exchange scoring
	serials      map[string]bool  // distinct leaf serials already reported (dedup)
}

// New builds a Scanner, loading all embedded reference data once.
func New(target tlsx.Target) (*Scanner, error) {
	db, err := ciphers.Load()
	if err != nil {
		return nil, err
	}
	lists, err := ciphers.LoadLists()
	if err != nil {
		return nil, err
	}
	stores, err := certs.Load()
	if err != nil {
		return nil, err
	}
	return &Scanner{
		DB:        db,
		Lists:     lists,
		Stores:    stores,
		Target:    target,
		supported: map[tlsx.Version]bool{},
		offered:   map[tlsx.Version][]ciphers.ID{},
	}, nil
}

// toTLSX converts the ciphers.ID candidate list into tlsx cipher codes (both
// are [2]byte, so the conversion is a layout-identical copy).
func toTLSX(ids []ciphers.ID) []tlsx.CipherID {
	out := make([]tlsx.CipherID, len(ids))
	for i, id := range ids {
		out[i] = tlsx.CipherID(id)
	}
	return out
}

// add is a small helper to append a finding.
func add(r *report.Result, id string, sev report.Severity, text, cve, cwe string) {
	r.Add(report.Finding{ID: id, Severity: sev, Finding: text, CVE: cve, CWE: cwe})
}
