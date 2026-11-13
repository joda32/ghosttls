package tlsx

import "math/big"

// hsMessage is a single parsed handshake message (type + body, no 4-byte header).
type hsMessage struct {
	typ  uint8
	body []byte
}

// splitHandshake parses a concatenated handshake byte stream into its messages.
// A trailing truncated message is ignored.
func splitHandshake(hs []byte) []hsMessage {
	var out []hsMessage
	for len(hs) >= 4 {
		t := hs[0]
		l := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if 4+l > len(hs) {
			break
		}
		out = append(out, hsMessage{typ: t, body: hs[4 : 4+l]})
		hs = hs[4+l:]
	}
	return out
}

// readHandshakeFlight reads records until a ServerHelloDone is seen, a fatal
// alert arrives, or the connection ends / maxRecs is reached. It returns the
// concatenated handshake bytes and whether a fatal alert was observed.
func readHandshakeFlight(c *conn, maxRecs int) (hs []byte, fatal bool) {
	for i := 0; i < maxRecs; i++ {
		r, err := c.readRecord()
		if err != nil {
			break
		}
		switch r.typ {
		case recHandshake:
			hs = append(hs, r.payload...)
			if containsHandshakeType(hs, hsServerHelloDone) {
				return hs, false
			}
		case recAlert:
			if len(r.payload) >= 2 && r.payload[0] == alertFatal {
				return hs, true
			}
		}
	}
	return hs, false
}

// dhParams holds the ephemeral Diffie-Hellman parameters from a DHE
// ServerKeyExchange message.
type dhParams struct {
	P  []byte // prime modulus, big-endian
	G  []byte // generator
	Ys []byte // server public value
}

// PrimeBits returns the bit length of the DH prime modulus.
func (d *dhParams) PrimeBits() int {
	return new(big.Int).SetBytes(d.P).BitLen()
}

// parseDHServerKeyExchange parses a (signed) DHE ServerKeyExchange body:
// dh_p<2..2^16-1>, dh_g<2..2^16-1>, dh_Ys<1..2^16-1>, then a signature we
// ignore.
func parseDHServerKeyExchange(body []byte) (*dhParams, bool) {
	r := body
	readVec := func() ([]byte, bool) {
		if len(r) < 2 {
			return nil, false
		}
		n := int(r[0])<<8 | int(r[1])
		r = r[2:]
		if n == 0 || len(r) < n {
			return nil, false
		}
		v := r[:n]
		r = r[n:]
		return v, true
	}
	p, ok := readVec()
	if !ok {
		return nil, false
	}
	g, ok := readVec()
	if !ok {
		return nil, false
	}
	ys, ok := readVec()
	if !ok {
		return nil, false
	}
	return &dhParams{P: p, G: g, Ys: ys}, true
}
