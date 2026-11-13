package tlsx

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"time"
)

// SSLv2 uses its own record framing (a 2-byte length with the high bit set),
// entirely separate from the TLS record layer. This ports sslv2_sockets() /
// parse_sslv2_serverhello() (testssl.sh L16484 / L13085).

// SSLv2Result reports an SSLv2 probe outcome.
type SSLv2Result struct {
	Supported bool      // a valid SSLv2 SERVER-HELLO was received
	Ciphers   [][3]byte // 3-byte SSLv2 cipher-kinds the server supports
}

// ProbeSSLv2 sends an SSLv2 CLIENT-HELLO offering the given 3-byte cipher specs
// and parses the SERVER-HELLO. A modern server typically answers an SSLv2 hello
// with a TLS alert (0x15 0x03 …), which we report as not supported.
func ProbeSSLv2(t Target, sslv2Ciphers [][3]byte) (*SSLv2Result, error) {
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	c, err := dialTarget(t, timeout)
	if err != nil {
		return nil, err
	}
	defer c.close()

	// SSLv2 over STARTTLS is not supported (vanishingly rare).
	if c.timeout > 0 {
		_ = c.nc.SetDeadline(time.Now().Add(c.timeout))
	}

	hello := buildSSLv2Hello(sslv2Ciphers)
	if _, err := c.nc.Write(hello); err != nil {
		return nil, err
	}

	// Read the 2-byte length header.
	var lenhdr [2]byte
	if _, err := io.ReadFull(c.nc, lenhdr[:]); err != nil {
		if err == io.EOF {
			return &SSLv2Result{Supported: false}, nil
		}
		return nil, err
	}
	// A TLS alert reply (0x15 0x03) means SSLv2 is not offered.
	if lenhdr[0] == recAlert && lenhdr[1] == 0x03 {
		return &SSLv2Result{Supported: false}, nil
	}
	if lenhdr[0]&0x80 == 0 {
		// Not an SSLv2 short record; treat as not supported.
		return &SSLv2Result{Supported: false}, nil
	}
	recLen := int(binary.BigEndian.Uint16(lenhdr[:]) & 0x7fff)
	if recLen < 11 {
		return &SSLv2Result{Supported: false}, nil
	}
	body := make([]byte, recLen)
	if _, err := io.ReadFull(c.nc, body); err != nil {
		return nil, err
	}
	return parseSSLv2ServerHello(body)
}

// buildSSLv2Hello constructs an SSLv2 CLIENT-HELLO record.
func buildSSLv2Hello(ciphers [][3]byte) []byte {
	cipherLen := len(ciphers) * 3
	// Body after the 2-byte length header.
	body := make([]byte, 0, 9+cipherLen+16)
	body = append(body, 0x01)                                // MSG-CLIENT-HELLO
	body = append(body, 0x00, 0x02)                          // version SSLv2
	body = append(body, byte(cipherLen>>8), byte(cipherLen)) // cipher-spec length
	body = append(body, 0x00, 0x00)                          // session-id length
	body = append(body, 0x00, 0x10)                          // challenge length (16)
	for _, cs := range ciphers {
		body = append(body, cs[0], cs[1], cs[2])
	}
	var challenge [16]byte
	_, _ = rand.Read(challenge[:])
	body = append(body, challenge[:]...)

	// 2-byte length header with the high bit set.
	hdr := uint16(0x8000) | uint16(len(body))
	return append([]byte{byte(hdr >> 8), byte(hdr)}, body...)
}

// parseSSLv2ServerHello parses the SERVER-HELLO body (after the 2-byte length
// header). Field layout (testssl L13092-13103):
//
//	byte0  handshake type (must be 04 = SERVER-HELLO)
//	byte1  session-id-hit
//	byte2  certificate type
//	byte3-4 version
//	byte5-6 certificate length
//	byte7-8 cipher-spec length  -> count = len/3
//	byte9-10 connection-id length
//	[cert][cipher-specs][connection-id]
func parseSSLv2ServerHello(body []byte) (*SSLv2Result, error) {
	if len(body) < 11 || body[0] != 0x04 {
		return &SSLv2Result{Supported: false}, nil
	}
	certLen := int(binary.BigEndian.Uint16(body[5:7]))
	cipherSpecLen := int(binary.BigEndian.Uint16(body[7:9]))
	connIDLen := int(binary.BigEndian.Uint16(body[9:11]))

	res := &SSLv2Result{Supported: true}
	// cipher specs follow the certificate.
	off := 11 + certLen
	if cipherSpecLen%3 != 0 || off+cipherSpecLen > len(body) {
		return res, nil // supported, but we can't read the cipher list
	}
	for i := off; i+3 <= off+cipherSpecLen; i += 3 {
		res.Ciphers = append(res.Ciphers, [3]byte{body[i], body[i+1], body[i+2]})
	}
	_ = connIDLen
	return res, nil
}
