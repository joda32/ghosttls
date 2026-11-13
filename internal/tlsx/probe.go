package tlsx

import (
	"errors"
	"io"
	"time"
)

// Target identifies what to connect to and how.
type Target struct {
	Addr       string        // host:port
	ServerName string        // SNI (usually the hostname)
	Timeout    time.Duration // connect + per-read timeout
	StartTLS   string        // "" for direct TLS, else protocol: smtp/imap/pop3/ftp/...
	Proxy      string        // optional HTTP proxy host:port; dials via CONNECT when set
	GREASE     bool          // insert RFC 8701 GREASE values into probes' ClientHello
}

// ProbeResult reports the outcome of a single ClientHello/ServerHello exchange,
// mirroring the information tls_sockets() returns.
type ProbeResult struct {
	Accepted    bool     // a ServerHello was received (handshake started)
	Rejected    bool     // server sent a fatal alert
	Version     Version  // negotiated protocol version
	Cipher      CipherID // negotiated cipher suite
	Compression uint8    // server-selected compression method (0 = null)
	SecureReneg bool     // server supports RFC 5746 secure renegotiation
}

// defaultTimeout is used when Target.Timeout is zero.
const defaultTimeout = 6 * time.Second

// Probe sends a ClientHello for the given target version/cipher list and parses
// the response. supVersions, if set, is sent as supported_versions (used for a
// strict TLS 1.3 probe). It performs at most one HelloRetryRequest round-trip.
func Probe(t Target, version Version, cipherList []CipherID, supVersions []Version) (*ProbeResult, error) {
	return probeOnce(t, version, cipherList, supVersions, t.GREASE)
}

// probeOnce is the shared ClientHello/ServerHello exchange, with GREASE
// injection controlled explicitly (so the GREASE check can force it on).
func probeOnce(t Target, version Version, cipherList []CipherID, supVersions []Version, grease bool) (*ProbeResult, error) {
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	c, err := dialTarget(t, timeout)
	if err != nil {
		return nil, err
	}
	defer c.close()

	if t.StartTLS != "" {
		if err := doStartTLS(c, t.StartTLS, t.ServerName); err != nil {
			return nil, err
		}
	}

	opts := &HelloOpts{
		Version:     version,
		Ciphers:     cipherList,
		ServerName:  t.ServerName,
		SupVersions: supVersions,
		GREASE:      grease,
	}
	if err := c.writeRaw(buildClientHello(opts)); err != nil {
		return nil, err
	}

	sh, err := readServerHello(c)
	if err != nil {
		if errors.Is(err, errFatalAlert) {
			return &ProbeResult{Rejected: true}, nil
		}
		return nil, err
	}

	// Handle one HelloRetryRequest.
	if sh.isHRR {
		// Middlebox-compat dummy CCS, then the second ClientHello.
		_ = c.writeRaw([]byte{recChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01})
		opts2 := &HelloOpts{
			Version:     version,
			Ciphers:     cipherList,
			ServerName:  t.ServerName,
			SupVersions: supVersions,
			GREASE:      grease,
			afterHRR:    true,
			cookie:      sh.cookie,
			hrrGroup:    sh.hrrGroup,
		}
		if err := c.writeRaw(buildClientHello(opts2)); err != nil {
			return nil, err
		}
		sh, err = readServerHello(c)
		if err != nil {
			if errors.Is(err, errFatalAlert) {
				return &ProbeResult{Rejected: true}, nil
			}
			return nil, err
		}
	}

	return &ProbeResult{
		Accepted:    true,
		Version:     sh.negotiatedVer,
		Cipher:      sh.cipher,
		Compression: sh.compression,
		SecureReneg: sh.secureReneg,
	}, nil
}

// ProbeGREASE sends a ClientHello seeded with RFC 8701 GREASE values and reports
// whether the server tolerates them: a tolerant server completes the handshake
// and selects a real (non-GREASE) cipher and version. A reset, alert or a
// GREASE value echoed back means the server is GREASE-intolerant.
func ProbeGREASE(t Target, version Version, cipherList []CipherID, supVersions []Version) (tolerant, accepted bool, err error) {
	res, err := probeOnce(t, version, cipherList, supVersions, true)
	if err != nil {
		return false, false, err
	}
	if !res.Accepted {
		return false, false, nil // rejected => intolerant
	}
	cipher := uint16(res.Cipher[0])<<8 | uint16(res.Cipher[1])
	if isGreaseValue(cipher) || isGreaseValue(uint16(res.Version)) {
		return false, true, nil // server echoed a GREASE value => mishandled
	}
	return true, true, nil
}

// ProbeCompression sends a ClientHello offering DEFLATE compression and reports
// the server's selected compression method (0 = null). Used by the CRIME check.
func ProbeCompression(t Target, version Version, cipherList []CipherID) (accepted bool, compression uint8, err error) {
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	c, err := dialTarget(t, timeout)
	if err != nil {
		return false, 0, err
	}
	defer c.close()
	if t.StartTLS != "" {
		if err := doStartTLS(c, t.StartTLS, t.ServerName); err != nil {
			return false, 0, err
		}
	}
	opts := &HelloOpts{Version: version, Ciphers: cipherList, ServerName: t.ServerName, OfferCompression: true}
	if err := c.writeRaw(buildClientHello(opts)); err != nil {
		return false, 0, err
	}
	sh, err := readServerHello(c)
	if err != nil {
		return false, 0, nil // alert/no hello => treat as not accepted
	}
	return true, sh.compression, nil
}

// ProbeNPN sends a TLS 1.2 ClientHello offering the next_protocol_negotiation
// extension and reports whether the server echoes it (indicating NPN/SPDY
// support). NPN is obsolete; this is a presence check only.
func ProbeNPN(t Target, version Version, cipherList []CipherID) (offered bool, err error) {
	c, err := sendClientHello(t, &HelloOpts{
		Version:    version,
		Ciphers:    cipherList,
		ServerName: t.ServerName,
		OfferNPN:   true,
	})
	if err != nil {
		return false, err
	}
	defer c.close()
	sh, err := readServerHello(c)
	if err != nil {
		return false, nil
	}
	return sh.npn, nil
}

// ProbeGroup offers a single named group (with ECDHE ciphers) and reports
// whether the server supports that curve: it either completes a ServerHello
// using it, or sends a HelloRetryRequest asking for that very group (which a
// server only does for a group it supports). Used to enumerate offered curves.
func ProbeGroup(t Target, version Version, group uint16, ecdheCiphers []CipherID, supVersions []Version) (bool, error) {
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	c, err := dialTarget(t, timeout)
	if err != nil {
		return false, err
	}
	defer c.close()
	if t.StartTLS != "" {
		if err := doStartTLS(c, t.StartTLS, t.ServerName); err != nil {
			return false, err
		}
	}
	opts := &HelloOpts{
		Version:     version,
		Ciphers:     ecdheCiphers,
		ServerName:  t.ServerName,
		SupVersions: supVersions,
		Groups:      []uint16{group},
	}
	if err := c.writeRaw(buildClientHello(opts)); err != nil {
		return false, err
	}
	sh, err := readServerHello(c)
	if err != nil {
		return false, nil // alert / no hello => not supported
	}
	if sh.isHRR {
		// HRR requesting our group means the server supports it (it wants a
		// key_share for a group it accepts).
		return sh.hrrGroup == group, nil
	}
	return true, nil
}

// ProbeSigAlg offers a single signature_algorithms value (with the given
// ciphers) and reports whether the server completes a ServerHello — i.e. it has
// a certificate it can sign with using that algorithm. Used to enumerate the
// server's supported signature algorithms.
func ProbeSigAlg(t Target, version Version, sigAlg uint16, cipherList []CipherID, supVersions []Version) (bool, error) {
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	c, err := dialTarget(t, timeout)
	if err != nil {
		return false, err
	}
	defer c.close()
	if t.StartTLS != "" {
		if err := doStartTLS(c, t.StartTLS, t.ServerName); err != nil {
			return false, err
		}
	}
	opts := &HelloOpts{
		Version:     version,
		Ciphers:     cipherList,
		ServerName:  t.ServerName,
		SupVersions: supVersions,
		SigAlgs:     []uint16{sigAlg},
	}
	if err := c.writeRaw(buildClientHello(opts)); err != nil {
		return false, err
	}
	sh, err := readServerHello(c)
	if err != nil {
		return false, nil
	}
	if sh.isHRR {
		return true, nil // negotiation proceeding => algorithm accepted
	}
	return true, nil
}

var errFatalAlert = errors.New("server sent fatal alert")

// readServerHello reads records until it finds a ServerHello handshake message,
// a fatal alert, or the connection ends.
func readServerHello(c *conn) (*serverHello, error) {
	var recs []*record
	for i := 0; i < 16; i++ {
		r, err := c.readRecord()
		if err != nil {
			if err == io.EOF && len(recs) == 0 {
				return nil, io.EOF
			}
			break
		}
		recs = append(recs, r)
		msgType, body, fatal, ok := firstHandshakeMessage(recs)
		if fatal {
			return nil, errFatalAlert
		}
		if ok && msgType == hsServerHello {
			return parseServerHello(body)
		}
		if ok {
			// Some other handshake message first; keep reading is unusual, but
			// stop to avoid hanging.
			break
		}
	}
	return nil, errNoServerHello
}
