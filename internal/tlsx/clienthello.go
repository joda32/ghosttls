package tlsx

import (
	"crypto/rand"
	"strings"
)

// CipherID is a 2-byte TLS cipher suite code. It is layout-identical to
// ciphers.ID so callers convert freely.
type CipherID [2]byte

// HelloOpts configures a ClientHello. Zero values give sensible defaults for a
// single-version probe.
type HelloOpts struct {
	// Version is the target/legacy protocol version. For VerTLS13 the record
	// and legacy_version fields are clamped to 0x0303 per RFC 8446.
	Version Version

	// Ciphers is the offered cipher suite list (already including any SCSV).
	Ciphers []CipherID

	// ServerName sets SNI (host_name). Empty omits the extension.
	ServerName string

	// SupVersions, when non-empty, is sent as the supported_versions extension
	// (highest first). If empty and Version >= VerTLS13, it defaults to
	// {Version}, giving a strict single-version 1.3 probe.
	SupVersions []Version

	// OfferCompression advertises DEFLATE (plus null) in compression_methods,
	// used by the CRIME check.
	OfferCompression bool

	// OfferHeartbeat adds the heartbeat extension (RFC 6520), used by the
	// Heartbleed check.
	OfferHeartbeat bool

	// OfferNPN adds the (empty) next_protocol_negotiation extension; a server
	// that supports NPN echoes it in its ServerHello.
	OfferNPN bool

	// GREASE injects RFC 8701 GREASE values into the cipher list, supported
	// groups, supported versions and a reserved extension. A tolerant server
	// ignores them and negotiates normally; an intolerant one fails the
	// handshake, which the GREASE check detects.
	GREASE bool

	// RenegInfo, when non-nil, is sent as the renegotiation_info (RFC 5746)
	// extension's renegotiated_connection value — the prior handshake's client
	// verify_data — so a secure-renegotiation server accepts a client-initiated
	// renegotiation ClientHello. An empty renegotiation_info is sent otherwise.
	RenegInfo []byte

	// SessionID, when non-nil, overrides the legacy_session_id field (used by
	// the Ticketbleed probe to send a short, known session id). An empty
	// non-nil slice sends a zero-length id.
	SessionID []byte

	// SessionTicket, when non-nil, adds a session_ticket (0x0023) extension
	// carrying this ticket (used by the Ticketbleed probe to resume).
	SessionTicket []byte

	// Groups, when non-empty, overrides the advertised supported_groups (and the
	// TLS 1.3 key_share for any group we can generate), used to enumerate which
	// named curves a server supports by offering one at a time.
	Groups []uint16

	// SigAlgs, when non-empty, overrides the signature_algorithms list, used to
	// enumerate which signature algorithms a server supports one at a time.
	SigAlgs []uint16

	// afterHRR switches the record version to 0x0303 and injects the HRR cookie
	// / server-selected key share group. Set by the HRR path.
	afterHRR bool
	cookie   []byte
	hrrGroup uint16 // if non-zero, send only this key_share group

	// keyShares holds the ephemeral shares generated for this hello, so the
	// caller can later derive secrets. Populated by buildClientHello.
	keyShares []*keyShare
}

// groupsToOffer returns the named groups advertised in supported_groups and
// (for TLS 1.3) key_share.
func (o *HelloOpts) groupsToOffer() []uint16 {
	if o.hrrGroup != 0 {
		return []uint16{o.hrrGroup}
	}
	if len(o.Groups) > 0 {
		return o.Groups
	}
	return []uint16{groupX25519, groupSecp256r1, groupSecp384r1, groupSecp521r1}
}

// recordVersion returns the TLS record-layer version for the ClientHello.
// testssl: 0x0300 for an SSLv3 probe, 0x0301 for CH1, 0x0303 after HRR.
func (o *HelloOpts) recordVersion() Version {
	if o.afterHRR {
		return VerTLS12
	}
	if o.Version == VerSSL30 {
		return VerSSL30
	}
	return VerTLS10
}

// legacyVersion returns the ClientHello.legacy_version field.
func (o *HelloOpts) legacyVersion() Version {
	if o.Version >= VerTLS13 {
		return VerTLS12
	}
	return o.Version
}

// buildClientHello constructs the full TLS record (type 22) carrying the
// ClientHello handshake message. It mutates o.keyShares with any generated
// ephemeral shares.
func buildClientHello(o *HelloOpts) []byte {
	// Build the handshake body first so we can wrap it in record framing.
	hs := &builder{}
	hs.u8(hsClientHello)
	hs.block24(func(w *builder) {
		w.u16(uint16(o.legacyVersion()))

		// 32-byte random (real randomness, unlike testssl's fixed value).
		var rnd [32]byte
		_, _ = rand.Read(rnd[:])
		w.raw(rnd[:])

		// legacy_session_id: an explicit SessionID if given, else 32 random
		// bytes for TLS 1.3 middlebox compat, else empty.
		w.block8(func(w *builder) {
			switch {
			case o.SessionID != nil:
				w.raw(o.SessionID)
			case o.Version >= VerTLS13:
				var sid [32]byte
				_, _ = rand.Read(sid[:])
				w.raw(sid[:])
			}
		})

		// cipher_suites (a GREASE value leads the list when requested).
		w.block16(func(w *builder) {
			if o.GREASE {
				w.u16(greaseCipher)
			}
			for _, c := range o.Ciphers {
				w.raw(c[:])
			}
		})

		// compression_methods: DEFLATE+null for the CRIME probe, else null only.
		w.block8(func(w *builder) {
			if o.OfferCompression {
				w.u8(1) // DEFLATE
			}
			w.u8(0) // null
		})

		// extensions (SSLv3 carries none).
		if o.Version != VerSSL30 {
			w.block16(func(w *builder) { writeExtensions(w, o) })
		}
	})

	rec := &builder{}
	rec.u8(recHandshake)
	rec.u16(uint16(o.recordVersion()))
	rec.block16(func(w *builder) { w.raw(hs.bytes()) })
	return rec.bytes()
}

// writeExtensions appends the ClientHello extensions in testssl's order,
// limited to the set needed for correct handshakes across SSLv3..TLS1.3.
func writeExtensions(w *builder, o *HelloOpts) {
	// SNI (0000)
	if o.ServerName != "" {
		host := strings.ToLower(o.ServerName)
		ext(w, extServerName, func(w *builder) {
			w.block16(func(w *builder) { // server_name_list
				w.u8(0) // name_type = host_name
				w.block16(func(w *builder) { w.raw([]byte(host)) })
			})
		})
	}

	// supported_versions (002b) for TLS 1.3 probes.
	supVers := o.SupVersions
	if len(supVers) == 0 && o.Version >= VerTLS13 {
		supVers = []Version{o.Version}
	}
	if len(supVers) > 0 {
		ext(w, extSupportedVersions, func(w *builder) {
			w.block8(func(w *builder) {
				if o.GREASE {
					w.u16(greaseVersion)
				}
				for _, v := range supVers {
					w.u16(uint16(v))
				}
			})
		})
	}

	// psk_key_exchange_modes (002d): psk_dhe_ke, for TLS 1.3.
	if o.Version >= VerTLS13 {
		ext(w, extPSKKeyExchangeModes, func(w *builder) {
			w.block8(func(w *builder) { w.u8(1) }) // mode 1 = psk_dhe_ke
		})
	}

	// signature_algorithms (000d) for TLS 1.2+.
	if o.Version >= VerTLS12 {
		sigAlgs := o.SigAlgs
		if len(sigAlgs) == 0 {
			sigAlgs = defaultSigAlgs
		}
		ext(w, extSignatureAlgorithms, func(w *builder) {
			w.block16(func(w *builder) {
				for _, sa := range sigAlgs {
					w.u16(sa)
				}
			})
		})
	}

	// supported_groups (000a). Always offered (needed for ECDHE on 1.0/1.1 too).
	groups := o.groupsToOffer()
	ext(w, extSupportedGroups, func(w *builder) {
		w.block16(func(w *builder) {
			if o.GREASE {
				w.u16(greaseGroup)
			}
			for _, g := range groups {
				w.u16(g)
			}
		})
	})

	// ec_point_formats (000b): uncompressed only.
	ext(w, extECPointFormats, func(w *builder) {
		w.block8(func(w *builder) { w.u8(0) }) // 0 = uncompressed
	})

	// key_share (0033) for TLS 1.3: generate real ephemeral shares.
	if o.Version >= VerTLS13 {
		// Offer shares for the ECDHE groups we can generate (skip FFDHE etc.).
		var shares []*keyShare
		for _, g := range groups {
			if ecdhCurve(g) == nil {
				continue
			}
			ks, err := generateKeyShare(g)
			if err != nil {
				continue
			}
			shares = append(shares, ks)
			// After an HRR we send only the single mandated group.
			if o.hrrGroup != 0 {
				break
			}
		}
		o.keyShares = shares
		ext(w, extKeyShare, func(w *builder) {
			w.block16(func(w *builder) { // client_shares
				for _, ks := range shares {
					w.u16(ks.group)
					w.block16(func(w *builder) { w.raw(ks.pub) })
				}
			})
		})
	}

	// cookie (002c) echoed after an HRR.
	if o.afterHRR && len(o.cookie) > 0 {
		ext(w, 0x002c, func(w *builder) {
			w.block16(func(w *builder) { w.raw(o.cookie) })
		})
	}

	// session_ticket (0023): carry a prior ticket, for the Ticketbleed probe.
	if o.SessionTicket != nil {
		ext(w, extSessionTicket, func(w *builder) { w.raw(o.SessionTicket) })
	}

	// next_protocol_negotiation (3374): empty, for the NPN probe.
	if o.OfferNPN {
		ext(w, extNPN, func(w *builder) {})
	}

	// heartbeat (000f): peer_allowed_to_send, for the Heartbleed probe.
	if o.OfferHeartbeat {
		ext(w, extHeartbeat, func(w *builder) { w.u8(1) })
	}

	// renegotiation_info (ff01): the prior verify_data for a renegotiation
	// ClientHello (RFC 5746), else empty. Harmless and widely expected.
	ext(w, extRenegotiationInfo, func(w *builder) {
		w.block8(func(w *builder) { w.raw(o.RenegInfo) })
	})

	// A reserved GREASE extension (empty), last, for the GREASE tolerance probe.
	if o.GREASE {
		ext(w, greaseExt, func(w *builder) {})
	}
}

// RFC 8701 GREASE values. Distinct values are used across the fields so a
// mis-handling server is more likely to surface. All are "reserved" codepoints
// a conformant server must ignore.
const (
	greaseCipher  uint16 = 0x0a0a
	greaseGroup   uint16 = 0x1a1a
	greaseVersion uint16 = 0x2a2a
	greaseExt     uint16 = 0x3a3a
)

// isGreaseValue reports whether v is one of the 16 RFC 8701 GREASE codepoints
// (both bytes equal and of the form 0xN A).
func isGreaseValue(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

// ext writes one extension: type, 16-bit length, body.
func ext(w *builder, typ uint16, body func(*builder)) {
	w.u16(typ)
	w.block16(body)
}

// defaultSigAlgs is a broad, modern signature_algorithms list (RFC 8446 codes):
// ECDSA, RSA-PSS, RSA-PKCS1 and EdDSA over SHA-256/384/512.
var defaultSigAlgs = []uint16{
	0x0403, // ecdsa_secp256r1_sha256
	0x0503, // ecdsa_secp384r1_sha384
	0x0603, // ecdsa_secp521r1_sha512
	0x0807, // ed25519
	0x0808, // ed448
	0x0804, // rsa_pss_rsae_sha256
	0x0805, // rsa_pss_rsae_sha384
	0x0806, // rsa_pss_rsae_sha512
	0x0809, // rsa_pss_pss_sha256
	0x080a, // rsa_pss_pss_sha384
	0x080b, // rsa_pss_pss_sha512
	0x0401, // rsa_pkcs1_sha256
	0x0501, // rsa_pkcs1_sha384
	0x0601, // rsa_pkcs1_sha512
	0x0201, // rsa_pkcs1_sha1 (legacy; helps old servers)
	0x0203, // ecdsa_sha1 (legacy)
}
