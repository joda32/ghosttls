// Package curves embeds testssl's named-group table (etc/curves.txt) and maps a
// TLS supported_groups / named_curve id to its IANA name and an equivalent
// symmetric-strength bit size, used for curve enumeration and key-exchange
// scoring.
package curves

import (
	"bufio"
	"bytes"
	_ "embed"
	"strconv"
	"strings"
)

//go:embed data/curves.txt
var curvesRaw []byte

// Curve is one named group.
type Curve struct {
	ID       uint16
	IANAName string
	OpenSSL  string // openssl ServerHello label (may be empty)
}

// table maps group id -> Curve, loaded once at init.
var table = load()

func load() map[uint16]Curve {
	m := map[uint16]Curve{}
	sc := bufio.NewScanner(bytes.NewReader(curvesRaw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}
		id, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			continue
		}
		c := Curve{ID: uint16(id), IANAName: strings.TrimSpace(parts[1])}
		if len(parts) >= 3 {
			c.OpenSSL = strings.TrimSpace(parts[2])
		}
		m[uint16(id)] = c
	}
	return m
}

// Name returns the IANA name for a group id, or "" if unknown.
func Name(id uint16) string {
	if c, ok := table[id]; ok {
		return c.IANAName
	}
	return ""
}

// Lookup returns the Curve for an id.
func Lookup(id uint16) (Curve, bool) {
	c, ok := table[id]
	return c, ok
}

// dhBits maps a curve id to the DH-prime-equivalent bit strength SSL Labs uses
// for key-exchange scoring (set_key_str_score takes the EC bit size directly, so
// these are the curve bit sizes: a 256-bit curve scores as EC-256, etc.).
var curveBits = map[uint16]int{
	19:  192,                                              // secp192r1
	21:  224,                                              // secp224r1
	23:  256,                                              // secp256r1 / prime256v1
	24:  384,                                              // secp384r1
	25:  521,                                              // secp521r1
	29:  253,                                              // x25519 (≈253-bit)
	30:  448,                                              // x448
	256: 2048, 257: 3072, 258: 4096, 259: 6144, 260: 8192, // ffdhe2048..8192
}

// Bits returns the EC/FFDHE bit strength for a group id (0 if unknown).
func Bits(id uint16) int { return curveBits[id] }
