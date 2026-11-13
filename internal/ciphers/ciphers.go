// Package ciphers holds the cipher-suite metadata database (from testssl's
// etc/cipher-mapping.txt) and the client candidate cipher lists used to build
// ClientHellos (from etc/tls_data.txt). Both files are embedded so the binary
// stays self-contained.
package ciphers

import (
	_ "embed"
	"fmt"
	"strings"
)

//go:embed data/cipher-mapping.txt
var cipherMapping string

//go:embed data/tls_data.txt
var tlsData string

// ID is a 2-byte TLS cipher suite code, e.g. {0x13,0x02}.
type ID [2]byte

// Hex renders the code as "0xNN,0xNN" (testssl style).
func (id ID) Hex() string { return fmt.Sprintf("0x%02X,0x%02X", id[0], id[1]) }

// Cipher is one row of the cipher database.
type Cipher struct {
	Code        ID     // 2-byte code (for TLS ciphers)
	SSLv2Code   []byte // 3-byte code (SSLv2 ciphers only; nil otherwise)
	OpenSSLName string
	RFCName     string // IANA/RFC name, or "-"
	Proto       string // protocol where first defined: SSLv2/SSLv3/TLSv1/TLSv1.2/TLSv1.3
	Kx          string // key exchange, e.g. "ECDH", "DH", "RSA", "any"
	Au          string // authentication, e.g. "RSA", "ECDSA", "None", "any"
	Enc         string // cipher+bits, e.g. "AESGCM(256)", "ChaCha20(256)"
	Mac         string // MAC, e.g. "AEAD", "SHA384"
	Export      bool
}

// DB is the parsed cipher database with lookup indexes.
type DB struct {
	All     []Cipher
	byCode  map[ID]*Cipher
	byOSSL  map[string]*Cipher
	byRFC   map[string]*Cipher
	bySSLv2 map[[3]byte]*Cipher
}

// stripParen removes a trailing "(…)" group, e.g. "AESGCM(256)" -> "AESGCM".
// Not currently needed by callers but kept for display helpers.

// trimField strips the "Kx=" / "Au=" / "Enc=" / "Mac=" prefix from a column.
func trimField(s string) string {
	if i := strings.IndexByte(s, '='); i >= 0 {
		return s[i+1:]
	}
	return s
}

// parseHexCode parses "0x13,0x02" (2-byte) or "0x05,0x00,0x80" (SSLv2 3-byte).
// It returns the 2-byte ID (zero for SSLv2-only) and the 3-byte slice (nil for
// 2-byte ciphers).
func parseHexCode(s string) (id ID, sslv2 []byte, err error) {
	parts := strings.Split(s, ",")
	bytes := make([]byte, 0, 3)
	for _, p := range parts {
		p = strings.TrimSpace(p)
		p = strings.TrimPrefix(p, "0x")
		var b byte
		if _, err = fmt.Sscanf(p, "%02x", &b); err != nil {
			return id, nil, fmt.Errorf("bad hex byte %q in %q: %w", p, s, err)
		}
		bytes = append(bytes, b)
	}
	switch len(bytes) {
	case 2:
		return ID{bytes[0], bytes[1]}, nil, nil
	case 3:
		return ID{}, bytes, nil
	default:
		return id, nil, fmt.Errorf("unexpected code length %d in %q", len(bytes), s)
	}
}

// Load parses the embedded cipher database. It is cheap enough to call once at
// startup; the result is reusable and read-only.
func Load() (*DB, error) {
	db := &DB{
		byCode:  map[ID]*Cipher{},
		byOSSL:  map[string]*Cipher{},
		byRFC:   map[string]*Cipher{},
		bySSLv2: map[[3]byte]*Cipher{},
	}
	for lineNo, line := range strings.Split(cipherMapping, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Columns: hexcode "-" ossl rfc proto Kx Au Enc Mac [export]
		f := strings.Fields(line)
		if len(f) < 9 {
			return nil, fmt.Errorf("cipher-mapping line %d: too few fields: %q", lineNo+1, line)
		}
		id, sslv2, err := parseHexCode(f[0])
		if err != nil {
			return nil, fmt.Errorf("cipher-mapping line %d: %w", lineNo+1, err)
		}
		c := Cipher{
			Code:        id,
			SSLv2Code:   sslv2,
			OpenSSLName: f[2],
			RFCName:     f[3],
			Proto:       f[4],
			Kx:          trimField(f[5]),
			Au:          trimField(f[6]),
			Enc:         trimField(f[7]),
			Mac:         trimField(f[8]),
			Export:      len(f) >= 10 && strings.EqualFold(f[9], "export"),
		}
		db.All = append(db.All, c)
	}
	// Build indexes after All is fully populated so pointers stay stable.
	for i := range db.All {
		c := &db.All[i]
		if c.SSLv2Code != nil {
			var k [3]byte
			copy(k[:], c.SSLv2Code)
			db.bySSLv2[k] = c
			continue
		}
		db.byCode[c.Code] = c
		db.byOSSL[c.OpenSSLName] = c
		if c.RFCName != "-" {
			db.byRFC[c.RFCName] = c
		}
	}
	return db, nil
}

// ByCode returns the cipher for a 2-byte code, or nil if unknown.
func (db *DB) ByCode(id ID) *Cipher { return db.byCode[id] }

// BySSLv2 returns the cipher for a 3-byte SSLv2 code, or nil.
func (db *DB) BySSLv2(code [3]byte) *Cipher { return db.bySSLv2[code] }

// SSLv2Codes returns every 3-byte SSLv2 cipher code in the database, for use as
// a CLIENT-HELLO cipher-spec list.
func (db *DB) SSLv2Codes() [][3]byte {
	var out [][3]byte
	for i := range db.All {
		if db.All[i].SSLv2Code != nil {
			var c [3]byte
			copy(c[:], db.All[i].SSLv2Code)
			out = append(out, c)
		}
	}
	return out
}

// ByOpenSSLName returns the cipher for an OpenSSL name, or nil.
func (db *DB) ByOpenSSLName(name string) *Cipher { return db.byOSSL[name] }

// Name returns the preferred display name for a code: OpenSSL name if known,
// else the raw hex. Mapping preference (openssl vs rfc) is a display concern
// handled by callers via the Cipher fields.
func (db *DB) Name(id ID) string {
	if c := db.byCode[id]; c != nil {
		return c.OpenSSLName
	}
	return id.Hex()
}

// --- Candidate cipher lists (etc/tls_data.txt) -------------------------------

// Lists holds the client candidate cipher lists parsed from tls_data.txt.
// These are the suites ghosttls offers in ClientHellos, independent of the
// metadata DB.
type Lists struct {
	TLS13 []ID // TLS13_CIPHER
	TLS12 []ID // TLS12_CIPHER (primary TLS1.2 list)
	TLS   []ID // TLS_CIPHER (SSLv3/TLS1.0/TLS1.1 list)
}

// extractVar returns the double-quoted body of a bash assignment
// `[readonly|declare] NAME="..."` spanning multiple lines in tls_data.txt.
func extractVar(src, name string) (string, bool) {
	// Find `NAME="` allowing a readonly/declare prefix on the same line.
	marker := name + "=\""
	idx := strings.Index(src, marker)
	if idx < 0 {
		return "", false
	}
	start := idx + len(marker)
	end := strings.IndexByte(src[start:], '"')
	if end < 0 {
		return "", false
	}
	return src[start : start+end], true
}

// parsePairs parses a body of "xx,yy, aa,bb, ..." hex pairs into IDs. Whitespace
// and newlines are ignored; the SCSV marker 00,ff is included if present.
func parsePairs(body string) ([]ID, error) {
	// Normalize: drop whitespace, split on commas, regroup into pairs.
	fields := strings.FieldsFunc(body, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r'
	})
	if len(fields)%2 != 0 {
		return nil, fmt.Errorf("odd number of hex bytes (%d) in cipher list", len(fields))
	}
	out := make([]ID, 0, len(fields)/2)
	for i := 0; i < len(fields); i += 2 {
		var hi, lo byte
		if _, err := fmt.Sscanf(fields[i], "%02x", &hi); err != nil {
			return nil, fmt.Errorf("bad hex %q: %w", fields[i], err)
		}
		if _, err := fmt.Sscanf(fields[i+1], "%02x", &lo); err != nil {
			return nil, fmt.Errorf("bad hex %q: %w", fields[i+1], err)
		}
		out = append(out, ID{hi, lo})
	}
	return out, nil
}

// LoadLists parses the embedded tls_data.txt candidate cipher lists.
func LoadLists() (*Lists, error) {
	l := &Lists{}
	for _, v := range []struct {
		name string
		dst  *[]ID
	}{
		{"TLS13_CIPHER", &l.TLS13},
		{"TLS12_CIPHER", &l.TLS12},
		{"TLS_CIPHER", &l.TLS},
	} {
		body, ok := extractVar(tlsData, v.name)
		if !ok {
			return nil, fmt.Errorf("tls_data.txt: variable %s not found", v.name)
		}
		ids, err := parsePairs(body)
		if err != nil {
			return nil, fmt.Errorf("tls_data.txt %s: %w", v.name, err)
		}
		*v.dst = ids
	}
	return l, nil
}
