package tlsx

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// hrrRandom is SHA-256("HelloRetryRequest"); a ServerHello whose random equals
// this is a HelloRetryRequest in disguise (RFC 8446 §4.1.3).
var hrrRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// serverHello is the parsed result of a ServerHello handshake message.
type serverHello struct {
	legacyVersion Version
	negotiatedVer Version // from supported_versions ext if present, else legacy
	cipher        CipherID
	compression   uint8 // server-selected compression method (0 = null)
	secureReneg   bool  // server echoed renegotiation_info (RFC 5746)
	heartbeat     bool  // server negotiated the heartbeat extension
	npn           bool  // server echoed next_protocol_negotiation (NPN/SPDY)
	isHRR         bool
	hrrGroup      uint16 // key_share group demanded by an HRR (0 if none)
	cookie        []byte // HRR cookie (nil if none)
	sessionID     []byte // echoed legacy_session_id (for the Ticketbleed probe)
	raw           []byte // the ServerHello message body
}

var (
	errNoServerHello = errors.New("no ServerHello in handshake flight")
	errShortHello    = errors.New("ServerHello malformed (too short)")
)

// parseServerHello parses a ServerHello message body (without the 4-byte
// handshake header).
func parseServerHello(body []byte) (*serverHello, error) {
	if len(body) < 2+32+1+2+1 {
		return nil, errShortHello
	}
	sh := &serverHello{raw: body}
	p := body
	sh.legacyVersion = Version(binary.BigEndian.Uint16(p[0:2]))
	p = p[2:]

	random := p[:32]
	p = p[32:]
	if bytes.Equal(random, hrrRandom) {
		sh.isHRR = true
	}

	// legacy_session_id
	if len(p) < 1 {
		return nil, errShortHello
	}
	sidLen := int(p[0])
	p = p[1:]
	if len(p) < sidLen+2+1 {
		return nil, errShortHello
	}
	sh.sessionID = append([]byte(nil), p[:sidLen]...)
	p = p[sidLen:]

	sh.cipher = CipherID{p[0], p[1]}
	p = p[2:]

	// compression_method
	sh.compression = p[0]
	p = p[1:]

	// Default negotiated version is the legacy field; supported_versions
	// overrides it below.
	sh.negotiatedVer = sh.legacyVersion

	// extensions (optional for old SSLv3/TLS1.0 hellos)
	if len(p) >= 2 {
		extLen := int(binary.BigEndian.Uint16(p[0:2]))
		p = p[2:]
		if extLen <= len(p) {
			parseServerExtensions(sh, p[:extLen])
		}
	}
	return sh, nil
}

// parseServerExtensions extracts the extensions ghosttls cares about:
// supported_versions (authoritative negotiated version), key_share and cookie
// (for HRR handling).
func parseServerExtensions(sh *serverHello, p []byte) {
	for len(p) >= 4 {
		typ := binary.BigEndian.Uint16(p[0:2])
		l := int(binary.BigEndian.Uint16(p[2:4]))
		p = p[4:]
		if l > len(p) {
			return
		}
		body := p[:l]
		p = p[l:]
		switch typ {
		case extSupportedVersions:
			if len(body) >= 2 {
				sh.negotiatedVer = Version(binary.BigEndian.Uint16(body[0:2]))
			}
		case extKeyShare:
			// In a ServerHello this is group(2)+keyexchange; in an HRR it is
			// just the selected group(2).
			if len(body) >= 2 {
				sh.hrrGroup = binary.BigEndian.Uint16(body[0:2])
			}
		case 0x002c: // cookie
			if len(body) >= 2 {
				cl := int(binary.BigEndian.Uint16(body[0:2]))
				if cl <= len(body)-2 {
					sh.cookie = append([]byte(nil), body[2:2+cl]...)
				}
			}
		case extRenegotiationInfo:
			sh.secureReneg = true
		case extHeartbeat:
			sh.heartbeat = true
		case extNPN:
			sh.npn = true
		}
	}
}

// reassembleHandshake concatenates the payloads of consecutive handshake
// records and returns the first handshake message's (type, body). It also
// reports whether a fatal alert was seen (connection rejected).
func firstHandshakeMessage(recs []*record) (msgType uint8, body []byte, fatalAlert bool, ok bool) {
	var hs []byte
	for _, r := range recs {
		switch r.typ {
		case recAlert:
			// level(1) description(1)
			if len(r.payload) >= 2 && r.payload[0] == alertFatal {
				return 0, nil, true, false
			}
		case recHandshake:
			hs = append(hs, r.payload...)
		}
	}
	if len(hs) < 4 {
		return 0, nil, false, false
	}
	msgType = hs[0]
	l := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+l > len(hs) {
		// Truncated (handshake spans more records than we read); return what we
		// have for ServerHello, which fits in the first record in practice.
		l = len(hs) - 4
	}
	return msgType, hs[4 : 4+l], false, true
}
