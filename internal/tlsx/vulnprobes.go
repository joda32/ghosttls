package tlsx

import (
	"net"
)

// This file holds the active vulnerability probes that keep the connection open
// after the ServerHello and inject raw records: Heartbleed (RFC 6520 leak),
// CCS injection (CVE-2014-0224) and TLS_FALLBACK_SCSV downgrade protection.

// sendClientHello dials (and, if configured, performs STARTTLS), then sends a
// ClientHello, returning the open connection for further exchange.
func sendClientHello(t Target, opts *HelloOpts) (*conn, error) {
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	c, err := dialTarget(t, timeout)
	if err != nil {
		return nil, err
	}
	if t.StartTLS != "" {
		if err := doStartTLS(c, t.StartTLS, t.ServerName); err != nil {
			c.close()
			return nil, err
		}
	}
	if err := c.writeRaw(buildClientHello(opts)); err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

// alertInfo is a parsed alert from the server.
type alertInfo struct {
	present bool
	level   uint8
	desc    uint8
}

// readFlight reads up to maxRecs records and returns them plus any read error
// (e.g. a timeout, which is meaningful for the CCS check).
func readFlight(c *conn, maxRecs int) ([]*record, error) {
	var recs []*record
	for i := 0; i < maxRecs; i++ {
		r, err := c.readRecord()
		if err != nil {
			return recs, err
		}
		recs = append(recs, r)
	}
	return recs, nil
}

// firstHSAndAlert returns the first handshake message type seen (if any) and the
// first alert (if any) across the records.
func firstHSAndAlert(recs []*record) (hsType uint8, hasHS bool, al alertInfo) {
	var hs []byte
	for _, r := range recs {
		switch r.typ {
		case recHandshake:
			hs = append(hs, r.payload...)
		case recAlert:
			if !al.present && len(r.payload) >= 2 {
				al = alertInfo{present: true, level: r.payload[0], desc: r.payload[1]}
			}
		}
	}
	if len(hs) >= 4 {
		hsType, hasHS = hs[0], true
	}
	return hsType, hasHS, al
}

// drainToServerHelloDone reads records until a ServerHelloDone handshake message
// (type 14) is seen, a fatal alert arrives, or the connection ends / maxRecs is
// reached. It returns the records read so it is non-destructive to alert info.
func drainToServerHelloDone(c *conn, maxRecs int) []*record {
	var recs []*record
	var hs []byte
	for i := 0; i < maxRecs; i++ {
		r, err := c.readRecord()
		if err != nil {
			break
		}
		recs = append(recs, r)
		if r.typ == recAlert {
			break
		}
		if r.typ == recHandshake {
			hs = append(hs, r.payload...)
			if containsHandshakeType(hs, hsServerHelloDone) {
				break
			}
		}
	}
	return recs
}

// containsHandshakeType walks a handshake byte stream and reports whether a
// message of the given type is present (handling multiple messages in one
// buffer).
func containsHandshakeType(hs []byte, want uint8) bool {
	for len(hs) >= 4 {
		t := hs[0]
		l := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if t == want {
			return true
		}
		if 4+l > len(hs) {
			return false
		}
		hs = hs[4+l:]
	}
	return false
}

// ProbeFallbackSCSV reports whether the server enforces downgrade protection.
// It connects with fallbackVer plus TLS_FALLBACK_SCSV (0x5600); a protected
// server replies with a fatal inappropriate_fallback alert (86). handshakeOK is
// true if the handshake instead succeeded (no protection on this fallback).
func ProbeFallbackSCSV(t Target, fallbackVer Version, cipherList []CipherID) (prevented, handshakeOK bool, err error) {
	offer := append(append([]CipherID{}, cipherList...), CipherID{0x56, 0x00})
	c, err := sendClientHello(t, &HelloOpts{Version: fallbackVer, Ciphers: offer, ServerName: t.ServerName})
	if err != nil {
		return false, false, err
	}
	defer c.close()
	recs, _ := readFlight(c, 8)
	hsType, hasHS, al := firstHSAndAlert(recs)
	if al.present && al.level == alertFatal && al.desc == 86 {
		return true, false, nil
	}
	if hasHS && hsType == hsServerHello {
		return false, true, nil
	}
	return false, false, nil
}

// ProbeCCS tests for OpenSSL CCS injection (CVE-2014-0224). It sends an early
// ChangeCipherSpec after the server flight; a patched server rejects it with a
// fatal alert, a vulnerable one accepts it silently (keeps the connection open,
// so our follow-up read times out).
func ProbeCCS(t Target, version Version, cipherList []CipherID) (vulnerable bool, err error) {
	c, err := sendClientHello(t, &HelloOpts{Version: version, Ciphers: cipherList, ServerName: t.ServerName})
	if err != nil {
		return false, err
	}
	defer c.close()

	flight := drainToServerHelloDone(c, 12)
	if _, _, al := firstHSAndAlert(flight); al.present && al.level == alertFatal {
		return false, nil // handshake already failed; inconclusive -> not vulnerable
	}

	// Inject the early ChangeCipherSpec.
	ccs := []byte{recChangeCipherSpec, byte(version >> 8), byte(version), 0x00, 0x01, 0x01}
	if err := c.writeRaw(ccs); err != nil {
		return false, nil
	}

	recs, rerr := readFlight(c, 2)
	if _, _, al := firstHSAndAlert(recs); al.present && al.level == alertFatal {
		return false, nil // explicit rejection => patched
	}
	// A timeout with no data means the server accepted the CCS and is waiting
	// for more handshake => vulnerable. An EOF/RST means it dropped us => not.
	if len(recs) == 0 {
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			return true, nil
		}
	}
	return false, nil
}

// ProbeHeartbleed tests for the Heartbleed memory disclosure (CVE-2014-0160). It
// negotiates the heartbeat extension, then sends a heartbeat request claiming a
// 16384-byte payload while sending none; a vulnerable server echoes that many
// bytes of its memory.
func ProbeHeartbleed(t Target, version Version, cipherList []CipherID) (vulnerable bool, err error) {
	c, err := sendClientHello(t, &HelloOpts{
		Version:        version,
		Ciphers:        cipherList,
		ServerName:     t.ServerName,
		OfferHeartbeat: true,
	})
	if err != nil {
		return false, err
	}
	defer c.close()

	drainToServerHelloDone(c, 12)

	// Heartbeat message: type=request(1), payload_length=0x4000, no actual
	// payload. Record length is 3.
	hb := []byte{recHeartbeat, byte(version >> 8), byte(version), 0x00, 0x03, 0x01, 0x40, 0x00}
	if err := c.writeRaw(hb); err != nil {
		return false, nil
	}

	recs, _ := readFlight(c, 6)
	for _, r := range recs {
		if r.typ == recHeartbeat && len(r.payload) > 3 {
			return true, nil // server returned more than we sent => leak
		}
		if r.typ == recAlert {
			return false, nil
		}
	}
	return false, nil
}
