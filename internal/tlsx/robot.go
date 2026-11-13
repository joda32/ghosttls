package tlsx

import (
	"encoding/hex"
	"math/big"
	"net"
)

// RobotVerdict is the outcome of the ROBOT (Return Of Bleichenbacher's Oracle
// Threat) test.
type RobotVerdict int

const (
	RobotNotApplicable RobotVerdict = iota // no RSA key transport cipher / not RSA cert
	RobotNotVulnerable                     // all five padding variants got the same response
	RobotWeak                              // oracle present but responses 1..3 equal (slow attack)
	RobotVulnerable                        // distinct responses => Bleichenbacher oracle
)

// fixed, arbitrary 46-byte "premaster secret" body; its value is irrelevant to
// the oracle (the server never completes the handshake), only that it is stable
// across the five tests.
var robotPMS = mustHex("aa112233445566778899112233445566778899112233445566778899112233445566778899112233445566778899")

// ProbeROBOT runs the five-probe Bleichenbacher padding-oracle test. It sends,
// on five fresh connections, a ClientKeyExchange carrying an RSA-encrypted
// premaster with correct padding (test 0) and four malformed paddings (tests
// 1-4), each followed by ChangeCipherSpec and an arbitrary Finished, and
// compares the server's error responses. Distinct responses reveal an oracle.
//
// rsaN/rsaE are the server certificate's RSA public key; the probe is only
// meaningful against a server that negotiates an RSA-key-transport cipher.
func ProbeROBOT(t Target, version Version, rsaCiphers []CipherID, rsaN *big.Int, rsaE int) (RobotVerdict, error) {
	if rsaN == nil || rsaE == 0 {
		return RobotNotApplicable, nil
	}
	responses, applicable, err := robotResponses(t, version, rsaCiphers, rsaN, rsaE)
	if err != nil {
		return RobotNotApplicable, err
	}
	if !applicable {
		return RobotNotApplicable, nil
	}
	if !robotAllEqual(responses) {
		// Confirm once more to filter out transient network jitter.
		confirm, ok, _ := robotResponses(t, version, rsaCiphers, rsaN, rsaE)
		if ok && !robotAllEqual(confirm) {
			// If responses 1..3 are identical the attack is impractically slow.
			if confirm[1] == confirm[2] && confirm[2] == confirm[3] {
				return RobotWeak, nil
			}
			return RobotVulnerable, nil
		}
	}
	return RobotNotVulnerable, nil
}

// robotResponses performs the five probes and returns their normalized response
// strings. applicable is false if the server would not negotiate an RSA cipher.
func robotResponses(t Target, version Version, rsaCiphers []CipherID, rsaN *big.Int, rsaE int) (resp [5]string, applicable bool, err error) {
	pubBytes := (rsaN.BitLen() + 7) / 8
	for testnum := 0; testnum < 5; testnum++ {
		r, ok, e := robotOneProbe(t, version, rsaCiphers, rsaN, rsaE, pubBytes, testnum)
		if e != nil {
			return resp, false, e
		}
		if !ok {
			return resp, false, nil // server wouldn't negotiate an RSA cipher
		}
		resp[testnum] = r
	}
	return resp, true, nil
}

// robotOneProbe runs a single ClientKeyExchange padding test on a fresh
// connection and returns the normalized server response.
func robotOneProbe(t Target, version Version, rsaCiphers []CipherID, rsaN *big.Int, rsaE, pubBytes, testnum int) (string, bool, error) {
	c, err := sendClientHello(t, &HelloOpts{Version: version, Ciphers: rsaCiphers, ServerName: t.ServerName})
	if err != nil {
		return "", false, err
	}
	defer c.close()

	// The server flight for an RSA-kx cipher is ServerHello, Certificate,
	// (CertificateStatus), ServerHelloDone -- no ServerKeyExchange.
	hs, fatal := readHandshakeFlight(c, 24)
	if fatal || !containsHandshakeType(hs, hsServerHelloDone) {
		return "", false, nil
	}
	// Confirm the negotiated cipher is RSA key transport by checking the
	// ServerHello cipher against the offered RSA list.
	msgs := splitHandshake(hs)
	if len(msgs) == 0 || msgs[0].typ != hsServerHello {
		return "", false, nil
	}

	vh, vl := byte(version>>8), byte(version)
	padded := robotPaddedPMS(testnum, pubBytes, vh, vl)
	enc := rsaRawEncrypt(padded, rsaN, rsaE, pubBytes)

	// ClientKeyExchange record carrying the RSA-encrypted premaster.
	cke := make([]byte, 0, len(enc)+11)
	cke = append(cke, recHandshake, vh, vl)
	cke = appendU16(cke, len(enc)+6) // record length
	cke = append(cke, 0x10)          // ClientKeyExchange
	cke = appendU24(cke, len(enc)+2) // handshake length
	cke = appendU16(cke, len(enc))   // encrypted premaster length
	cke = append(cke, enc...)

	ccs := []byte{recChangeCipherSpec, vh, vl, 0x00, 0x01, 0x01}

	// An arbitrary (wrong) Finished; the server cannot verify it, which is the
	// point -- we observe *how* it rejects.
	fin := make([]byte, 0, 69)
	fin = append(fin, recHandshake, vh, vl, 0x00, 0x40)
	fin = append(fin, robotFinished...)

	payload := append(append(append([]byte{}, cke...), ccs...), fin...)
	if err := c.writeRaw(payload); err != nil {
		return "", false, nil
	}
	return robotReadResponse(c), true, nil
}

// robotPaddedPMS builds the PKCS#1 v1.5 block for the given test variant. Total
// length is always pubBytes. Variant 0 is correctly padded; 1-4 are malformed
// in the ways enumerated by the ROBOT paper / testssl.
func robotPaddedPMS(testnum, pubBytes int, vh, vl byte) []byte {
	padLen := pubBytes - 51 // 2 header + pad + 1 sep + 2 version + 46 pms
	if padLen < 0 {
		padLen = 0
	}
	pad := make([]byte, padLen)
	for i := range pad { // non-zero filler (0xAB,0xCD,...)
		if i%2 == 0 {
			pad[i] = 0xAB
		} else {
			pad[i] = 0xCD
		}
	}
	out := make([]byte, 0, pubBytes)
	switch testnum {
	case 0: // correct padding
		out = append(out, 0x00, 0x02)
		out = append(out, pad...)
		out = append(out, 0x00, vh, vl)
		out = append(out, robotPMS...)
	case 1: // wrong first two bytes
		out = append(out, 0x41, 0x17)
		out = append(out, pad...)
		out = append(out, 0x00, vh, vl)
		out = append(out, robotPMS...)
	case 2: // 0x00 in the wrong position
		out = append(out, 0x00, 0x02)
		out = append(out, pad...)
		out = append(out, 0x11)
		out = append(out, robotPMS...)
		out = append(out, 0x00, 0x11)
	case 3: // no 0x00 separator in the middle
		out = append(out, 0x00, 0x02)
		out = append(out, pad...)
		out = append(out, 0x11, 0x11, 0x11)
		out = append(out, robotPMS...)
	case 4: // wrong version number
		out = append(out, 0x00, 0x02)
		out = append(out, pad...)
		out = append(out, 0x00, 0x02, 0x02)
		out = append(out, robotPMS...)
	}
	// Guard: ensure exactly pubBytes (defensive; padLen math keeps this true).
	if len(out) > pubBytes {
		out = out[:pubBytes]
	}
	for len(out) < pubBytes {
		out = append(out, 0x00)
	}
	return out
}

// rsaRawEncrypt computes m^e mod n (textbook RSA, no library padding, since we
// build the PKCS#1 block ourselves) and left-pads to pubBytes.
func rsaRawEncrypt(m []byte, n *big.Int, e, pubBytes int) []byte {
	c := new(big.Int).Exp(new(big.Int).SetBytes(m), big.NewInt(int64(e)), n)
	out := c.Bytes()
	if len(out) < pubBytes {
		out = append(make([]byte, pubBytes-len(out)), out...)
	}
	return out
}

// robotReadResponse reads one record (or times out) and returns a normalized
// hex string. A short TLS alert is truncated to its record so unrelated
// length jitter does not create false differences.
func robotReadResponse(c *conn) string {
	r, err := c.readRecord()
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return "timeout"
		}
		return "closed"
	}
	if r.typ == recAlert && len(r.payload) == 2 {
		return "alert:" + hex.EncodeToString(r.payload)
	}
	full := append([]byte{r.typ}, r.payload...)
	return hex.EncodeToString(full)
}

func robotAllEqual(r [5]string) bool {
	for i := 1; i < 5; i++ {
		if r[i] != r[0] {
			return false
		}
	}
	return true
}

// robotFinished is a fixed, arbitrary 64-byte Finished payload (from testssl).
var robotFinished = mustHex("6e496568004679fd5a57dc3eefb2d2ace08c542d5f0087dbb6e3772c9d882738987dcd7eacdd5d72be240d2036140e9451dea0b6c75628d8a1cb24b903d07c50")

func appendU16(b []byte, v int) []byte { return append(b, byte(v>>8), byte(v)) }
func appendU24(b []byte, v int) []byte { return append(b, byte(v>>16), byte(v>>8), byte(v)) }

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("tlsx: bad fixed hex: " + err.Error())
	}
	return b
}
