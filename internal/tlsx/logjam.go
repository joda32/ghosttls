package tlsx

import (
	"encoding/hex"
	"strings"
)

// DHResult reports the ephemeral Diffie-Hellman parameters a server used for a
// DHE handshake.
type DHResult struct {
	Negotiated bool   // a DHE cipher was negotiated and a ServerKeyExchange parsed
	PrimeBits  int    // bit length of the DH prime modulus p
	PrimeHex   string // uppercase hex of p (for common-prime matching)
}

// ProbeDHParams offers a DHE cipher list at the given (<=TLS1.2) version and, if
// the server negotiates a DHE suite, parses the ServerKeyExchange to recover the
// Diffie-Hellman prime. It underlies the Logjam weak-prime check (run_logjam).
func ProbeDHParams(t Target, version Version, dheCiphers []CipherID) (*DHResult, error) {
	c, err := sendClientHello(t, &HelloOpts{
		Version:    version,
		Ciphers:    dheCiphers,
		ServerName: t.ServerName,
	})
	if err != nil {
		return nil, err
	}
	defer c.close()

	hs, fatal := readHandshakeFlight(c, 24)
	if fatal {
		return &DHResult{}, nil
	}
	for _, m := range splitHandshake(hs) {
		if m.typ != hsServerKeyExchange {
			continue
		}
		dh, ok := parseDHServerKeyExchange(m.body)
		if !ok {
			return &DHResult{}, nil
		}
		return &DHResult{
			Negotiated: true,
			PrimeBits:  dh.PrimeBits(),
			PrimeHex:   normalizeHex(dh.P),
		}, nil
	}
	return &DHResult{}, nil
}

// normalizeHex renders p as uppercase hex with no leading zero bytes, matching
// the representation used in testssl's common-primes.txt.
func normalizeHex(p []byte) string {
	for len(p) > 1 && p[0] == 0 {
		p = p[1:]
	}
	return strings.ToUpper(hex.EncodeToString(p))
}
