// Package tlsx is ghosttls's pure-Go TLS/SSL wire engine. It hand-crafts
// ClientHello records and parses ServerHello/handshake responses for SSLv3
// through TLS 1.3 (SSLv2 lives in sslv2.go), replacing testssl.sh's
// tls_sockets()/prepare_tls_clienthello()/parse_tls_serverhello() and its raw
// /dev/tcp socket plumbing.
//
// Unlike testssl, which ships fixed ephemeral keypairs and uses bash poll-read
// loops, ghosttls generates real ephemeral key shares (crypto/ecdh) and reads
// framed records over net.Conn with real deadlines.
package tlsx

// Version is a TLS/SSL protocol version as the on-wire uint16.
type Version uint16

const (
	VerSSL20 Version = 0x0200
	VerSSL30 Version = 0x0300
	VerTLS10 Version = 0x0301
	VerTLS11 Version = 0x0302
	VerTLS12 Version = 0x0303
	VerTLS13 Version = 0x0304
)

// String returns the testssl-style protocol label.
func (v Version) String() string {
	switch v {
	case VerSSL20:
		return "SSLv2"
	case VerSSL30:
		return "SSLv3"
	case VerTLS10:
		return "TLSv1"
	case VerTLS11:
		return "TLSv1.1"
	case VerTLS12:
		return "TLSv1.2"
	case VerTLS13:
		return "TLSv1.3"
	default:
		return "unknown"
	}
}

// TLS record content types (RFC 8446 §5.1).
const (
	recChangeCipherSpec uint8 = 20 // 0x14
	recAlert            uint8 = 21 // 0x15
	recHandshake        uint8 = 22 // 0x16
	recApplicationData  uint8 = 23 // 0x17
	recHeartbeat        uint8 = 24 // 0x18
)

// Handshake message types.
const (
	hsClientHello         uint8 = 1
	hsServerHello         uint8 = 2
	hsNewSessionTicket    uint8 = 4
	hsHelloRetryRequest   uint8 = 6 // draft form; real HRR is a ServerHello with a magic random
	hsEncryptedExtensions uint8 = 8
	hsCertificate         uint8 = 11
	hsServerKeyExchange   uint8 = 12
	hsCertificateRequest  uint8 = 13
	hsServerHelloDone     uint8 = 14
	hsCertificateVerify   uint8 = 15
	hsClientKeyExchange   uint8 = 16
	hsFinished            uint8 = 20
	hsCertificateStatus   uint8 = 22
)

// Alert levels.
const (
	alertWarning uint8 = 1
	alertFatal   uint8 = 2
)

// Extension type numbers (RFC 8446 §4.2 and friends).
const (
	extServerName          uint16 = 0x0000
	extSupportedGroups     uint16 = 0x000a
	extECPointFormats      uint16 = 0x000b
	extSignatureAlgorithms uint16 = 0x000d
	extStatusRequest       uint16 = 0x0005
	extALPN                uint16 = 0x0010
	extSignedCertTimestamp uint16 = 0x0012
	extSessionTicket       uint16 = 0x0023
	extSupportedVersions   uint16 = 0x002b
	extPSKKeyExchangeModes uint16 = 0x002d
	extKeyShare            uint16 = 0x0033
	extHeartbeat           uint16 = 0x000f
	extNPN                 uint16 = 0x3374
	extRenegotiationInfo   uint16 = 0xff01
)

// Named group (curve) codes we offer / recognise.
const (
	groupX25519    uint16 = 0x001d
	groupSecp256r1 uint16 = 0x0017
	groupSecp384r1 uint16 = 0x0018
	groupSecp521r1 uint16 = 0x0019
	groupX448      uint16 = 0x001e
	groupFFDHE2048 uint16 = 0x0100
	groupFFDHE3072 uint16 = 0x0101
	groupFFDHE4096 uint16 = 0x0102
)
