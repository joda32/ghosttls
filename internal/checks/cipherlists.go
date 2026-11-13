package checks

import (
	"strings"

	"ghosttls/internal/ciphers"
	"ghosttls/internal/report"
	"ghosttls/internal/tlsx"
)

// Cipherlists implements run_cipherlists (testssl L6660): it probes whether the
// server offers any cipher from each risk category, and rates accordingly
// (testssl's rating→severity map, L6567-6638).
func (s *Scanner) Cipherlists(r *report.Result) {
	type category struct {
		id        string
		label     string
		pred      func(*ciphers.Cipher) bool
		ifOffered report.Severity
		ifAbsent  report.Severity
	}
	cats := []category{
		{"cipherlist_NULL", "NULL ciphers (no encryption)", predNULL, report.SevCritical, report.SevOK},
		{"cipherlist_aNULL", "Anonymous NULL ciphers (no authentication)", predAnon, report.SevCritical, report.SevOK},
		{"cipherlist_EXPORT", "Export ciphers (w/o ADH+NULL)", predExport, report.SevCritical, report.SevOK},
		{"cipherlist_LOW", "LOW: 64 Bit + DES, RC2, RC4 (w/o export)", predLow, report.SevHigh, report.SevOK},
		{"cipherlist_3DES_IDEA", "Triple DES / IDEA", pred3DES, report.SevMedium, report.SevInfo},
		{"cipherlist_OBSOLETE_CBC", "Obsoleted CBC ciphers (AES, ARIA etc.)", predObsoleteCBC, report.SevLow, report.SevInfo},
		{"cipherlist_STRONG_NOFS", "Strong encryption (AEAD), no FS", predStrongNoFS, report.SevOK, report.SevInfo},
		{"cipherlist_STRONG_FS", "Forward Secrecy strong encryption (AEAD)", predStrongFS, report.SevOK, report.SevMedium},
	}
	for _, c := range cats {
		offered := s.categoryOffered(c.pred)
		sev := c.ifAbsent
		state := "not offered"
		if offered {
			sev = c.ifOffered
			state = "offered"
		}
		add(r, c.id, sev, c.label+": "+state, "", "")
	}
}

// categoryOffered reports whether any cipher matching pred is accepted by the
// server on any supported protocol. TLS 1.3 ciphers (always AEAD+FS) are probed
// at 1.3; the rest are probed across the supported <=1.2 protocols.
func (s *Scanner) categoryOffered(pred func(*ciphers.Cipher) bool) bool {
	// Collect matching 2-byte codes, split into 1.3 and legacy.
	var legacy, tls13 []tlsx.CipherID
	for i := range s.DB.All {
		c := &s.DB.All[i]
		if c.SSLv2Code != nil || !pred(c) {
			continue
		}
		if c.Proto == "TLSv1.3" {
			tls13 = append(tls13, tlsx.CipherID(c.Code))
		} else {
			legacy = append(legacy, tlsx.CipherID(c.Code))
		}
	}

	// Legacy probe across supported protocols, high to low.
	if len(legacy) > 0 {
		for _, ver := range []tlsx.Version{tlsx.VerTLS12, tlsx.VerTLS11, tlsx.VerTLS10, tlsx.VerSSL30} {
			if !s.supported[ver] {
				continue
			}
			if _, ok := s.negotiatedCipher(ver, append(chunkOffer(legacy), scsv), nil); ok {
				return true
			}
		}
	}
	// TLS 1.3 probe.
	if len(tls13) > 0 && s.supported[tlsx.VerTLS13] {
		if _, ok := s.negotiatedCipher(tlsx.VerTLS13, append(tls13, scsv), []tlsx.Version{tlsx.VerTLS13}); ok {
			return true
		}
	}
	return false
}

// chunkOffer caps an offered list at 127 entries (older servers choke at >=128).
func chunkOffer(in []tlsx.CipherID) []tlsx.CipherID {
	if len(in) > 127 {
		return append([]tlsx.CipherID{}, in[:127]...)
	}
	return append([]tlsx.CipherID{}, in...)
}

// --- category predicates (operate on cipher metadata) ---

func encOf(c *ciphers.Cipher) string { return strings.ToUpper(c.Enc) }

func predNULL(c *ciphers.Cipher) bool {
	return strings.Contains(encOf(c), "NULL")
}

func predAnon(c *ciphers.Cipher) bool {
	return strings.EqualFold(c.Au, "None") || strings.Contains(strings.ToUpper(c.Kx), "ANON")
}

func predExport(c *ciphers.Cipher) bool {
	return c.Export && !predNULL(c) && !predAnon(c)
}

func predLow(c *ciphers.Cipher) bool {
	if c.Export || predNULL(c) {
		return false
	}
	e := encOf(c)
	// single DES (56-bit), RC2, RC4 — the classic "LOW" bucket.
	return (strings.Contains(e, "DES(") && !strings.Contains(e, "3DES")) ||
		strings.Contains(e, "RC2") || strings.Contains(e, "RC4")
}

func pred3DES(c *ciphers.Cipher) bool {
	e := encOf(c)
	return strings.Contains(e, "3DES") || strings.Contains(e, "IDEA")
}

// isAEAD reports an authenticated-encryption cipher.
func isAEAD(c *ciphers.Cipher) bool { return strings.EqualFold(c.Mac, "AEAD") }

func predObsoleteCBC(c *ciphers.Cipher) bool {
	if isAEAD(c) || predNULL(c) || predAnon(c) || c.Export {
		return false
	}
	// Non-AEAD block/stream ciphers that aren't already LOW/3DES — i.e. CBC
	// with HMAC (AES-CBC-SHA etc.).
	return !predLow(c) && !pred3DES(c)
}

func predStrongNoFS(c *ciphers.Cipher) bool {
	return isAEAD(c) && !isForwardSecret(c.Kx)
}

func predStrongFS(c *ciphers.Cipher) bool {
	return isAEAD(c) && isForwardSecret(c.Kx)
}
