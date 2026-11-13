// Package rating implements testssl.sh's experimental SSL-Labs letter-grade
// engine (run_rating, testssl.sh L25060), following the "SSL Server Rating
// Guide" version 2009r. It is a pure function over a plain Input so it has no
// TLS or network dependencies and can be unit-tested in isolation; the checks
// package builds the Input from its cached probe results.
//
// The score is the weighted sum of three categories — Protocol Support (30%),
// Key Exchange (30%) and Cipher Strength (40%) — then clamped by a set of
// "grade caps" (hard upper bounds triggered by specific weaknesses) and, for a
// flawless configuration, promoted to A+/A-.
package rating

import "sort"

// Protocol enumerates the SSL/TLS versions relevant to scoring.
type Protocol int

const (
	SSLv2 Protocol = iota
	SSLv3
	TLS10
	TLS11
	TLS12
	TLS13
)

// Input is everything the grade engine needs, gathered from the other checks.
type Input struct {
	// Protocols[p] is true when version p is offered by the server.
	Protocols map[Protocol]bool

	// CipherBits holds the symmetric key size (in bits) of every cipher the
	// server accepted, across all protocols. Drives Category 3.
	CipherBits []int
	// HasForwardSecrecy is true if any offered cipher provides FS (ECDHE/DHE).
	HasForwardSecrecy bool
	// HasAEAD is true if any offered cipher is an AEAD cipher.
	HasAEAD bool
	// AnyExport is true if any offered cipher is an export-grade suite.
	AnyExport bool
	// CiphersKnown is true once cipher enumeration has run (so an empty
	// CipherBits means "none offered" rather than "not checked").
	CiphersKnown bool

	// Certificate facts (zero value = not retrieved / not applicable).
	CertRetrieved bool
	KeyType       string // "RSA", "EC", "DSA", "DH", "EdDSA"
	KeyBits       int
	// Keys holds every retrieved leaf certificate's public key. A dual-cert
	// server (e.g. an ECDSA + RSA pair behind one vhost) presents more than one;
	// the key-exchange score is the minimum across all of them, mirroring
	// testssl's KEY_EXCH_SCORE, which is a running minimum over every server
	// certificate. When empty, the single KeyType/KeyBits fields are used.
	Keys         []KeyInfo
	SigSHA1      bool // certificate signed with SHA-1
	SigMD5       bool // certificate signed with MD5/MD2
	Trusted      bool // chain verified by at least the Mozilla store
	Expired      bool
	SelfSigned   bool
	HostMismatch bool

	// Vulnerabilities / transport.
	Heartbleed  bool
	Robot       bool
	Ticketbleed bool
	StartTLS    bool // STARTTLS transport (MITM-downgradable) -> hard T cap

	// ExtraCaps and ExtraWarnings let other checks (e.g. HTTP header analysis)
	// feed grade caps and warnings the core engine does not compute itself.
	ExtraCaps     []Cap
	ExtraWarnings []string
}

// Cap is a grade cap contributed by a check outside the core categories.
type Cap struct {
	Grade  string // "A".."F", or hard caps "T"/"M"
	Reason string
}

// KeyInfo is one leaf certificate's public key type and size.
type KeyInfo struct {
	Type string // "RSA", "EC", "DSA", "DH", "EdDSA"
	Bits int
}

// Grade is the computed rating.
type Grade struct {
	ProtocolScore, ProtocolWeighted       int
	KeyExchangeScore, KeyExchangeWeighted int
	CipherScore, CipherWeighted           int
	FinalScore                            int
	Grade                                 string // "A+", "A", "A-", "B".."F", or the hard caps "T"/"M"
	CapReasons                            []string
	Warnings                              []string
}

// hard-cap sentinels beyond the A..F letter scale.
const (
	capT = "T" // certificate not trusted / invalid
	capM = "M" // hostname mismatch
)

type capState struct {
	letter  string // worst A..F letter cap so far ("" = none)
	special string // "T" or "M" if a hard cap was set ("" = none)
	reasons []string
}

// setCap records a grade cap. T and M are hard caps that override the letter
// scale; among letters the worst (alphabetically largest, F being worst) wins.
func (c *capState) setCap(grade, reason string) {
	c.reasons = append(c.reasons, "Grade capped to "+grade+". "+reason)
	switch grade {
	case capT, capM:
		// T/M are special; last special write wins (matches testssl ordering,
		// where trust issues are evaluated after a name mismatch).
		c.special = grade
	default:
		if c.letter == "" || grade > c.letter {
			c.letter = grade
		}
	}
}

// effective returns the active cap: a special (T/M) if set, else the letter cap.
func (c *capState) effective() string {
	if c.special != "" {
		return c.special
	}
	return c.letter
}

// Compute runs the rating algorithm and returns the grade breakdown.
func Compute(in Input) Grade {
	var caps capState
	var warnings []string

	if in.StartTLS {
		caps.setCap(capT, "STARTTLS is prone to MITM downgrade attacks; per RFC 8314 prefer implicit TLS")
	}

	// Certificate-driven caps.
	if in.CertRetrieved {
		if in.HostMismatch {
			caps.setCap(capM, "Domain name mismatch")
		}
		if !in.Trusted {
			caps.setCap(capT, "Untrusted certificate chain")
		}
		if in.Expired {
			caps.setCap(capT, "Certificate expired")
		}
		if in.SelfSigned {
			caps.setCap(capT, "Self-signed certificate")
		}
		if in.SigSHA1 {
			caps.setCap(capT, "Uses SHA1 algorithm")
		}
		if in.SigMD5 {
			caps.setCap("F", "Supports an insecure signature (MD5)")
		}
	}

	if in.Heartbleed {
		caps.setCap("F", "Vulnerable to Heartbleed")
	}
	if in.Robot {
		caps.setCap("F", "Vulnerable to ROBOT")
	}
	if in.Ticketbleed {
		caps.setCap("F", "Vulnerable to Ticketbleed")
	}
	for _, c := range in.ExtraCaps {
		caps.setCap(c.Grade, c.Reason)
	}
	warnings = append(warnings, in.ExtraWarnings...)

	// ---- Category 1: Protocol Support (30%) ----
	c1Best, c1Worst := protocolScores(in.Protocols, &caps)
	c1 := (c1Best + c1Worst) / 2
	c1w := c1 * 30 / 100

	if in.Protocols[SSLv2] {
		caps.setCap("F", "SSLv2 is offered")
	}
	if in.Protocols[SSLv3] {
		caps.setCap("B", "SSLv3 is offered")
	}
	if in.Protocols[TLS10] {
		caps.setCap("B", "TLS 1.0 offered")
	}
	if in.Protocols[TLS11] {
		caps.setCap("B", "TLS 1.1 offered")
	}
	if !in.Protocols[TLS12] && !in.Protocols[TLS13] {
		caps.setCap("C", "TLS 1.2 is not offered")
	}
	if !in.Protocols[TLS13] {
		warnings = append(warnings, "TLS 1.3 is not supported")
	}

	// ---- Category 2: Key Exchange (30%) ----
	c2 := keyExchangeScore(in)
	if c2 <= 40 {
		caps.setCap("F", "Using an insecure public key and/or ephemeral key")
	} else if c2 <= 80 {
		caps.setCap("B", "Using a weak public key and/or ephemeral key")
	}
	c2w := c2 * 30 / 100

	// ---- Category 3: Cipher Strength (40%) ----
	c3 := cipherStrengthScore(in, &caps)
	c3w := c3 * 40 / 100

	if in.CiphersKnown && !in.HasForwardSecrecy && len(in.CipherBits) > 0 {
		caps.setCap("B", "Forward Secrecy (FS) is not supported")
	}
	if in.CiphersKnown && !in.HasAEAD && len(in.CipherBits) > 0 {
		caps.setCap("B", "No AEAD ciphers offered")
	}
	if in.AnyExport {
		caps.setCap("F", "Export suite offered")
	}

	// ---- Final score ----
	var final int
	if c1 == 0 || c2 == 0 || c3 == 0 {
		final = 0
	} else {
		final = c1w + c2w + c3w
	}

	g := Grade{
		ProtocolScore: c1, ProtocolWeighted: c1w,
		KeyExchangeScore: c2, KeyExchangeWeighted: c2w,
		CipherScore: c3, CipherWeighted: c3w,
		FinalScore: final,
		Warnings:   sortedUnique(warnings),
	}

	cap := caps.effective()
	// If a hard F/T/M cap is set, the score is reported as zero.
	if cap == "F" || cap == capT || cap == capM {
		g.ProtocolScore, g.ProtocolWeighted = 0, 0
		g.KeyExchangeScore, g.KeyExchangeWeighted = 0, 0
		g.CipherScore, g.CipherWeighted = 0, 0
		g.FinalScore = 0
		g.Grade = cap
		g.CapReasons = sortedReasons(caps.reasons)
		return g
	}

	preCap := letterForScore(final)
	g.Grade = applyCap(preCap, cap, len(g.Warnings))
	g.CapReasons = sortedReasons(caps.reasons)
	return g
}

// protocolScores computes the best/worst protocol points for Category 1 and
// applies the "SSLv3 is the best protocol" F cap.
func protocolScores(p map[Protocol]bool, caps *capState) (best, worst int) {
	switch {
	case p[TLS13] || p[TLS12]:
		best = 100
	case p[TLS11]:
		best = 95
	case p[TLS10]:
		best = 90
	case p[SSLv3]:
		best = 80
		caps.setCap("F", "SSLv3 is the best protocol offered")
	default:
		best = 0 // SSLv2 only, or nothing
	}
	switch {
	case p[SSLv2]:
		worst = 0
	case p[SSLv3]:
		worst = 80
	case p[TLS10]:
		worst = 90
	case p[TLS11]:
		worst = 95
	default:
		worst = 100
	}
	return best, worst
}

// keyExchangeScore mirrors set_key_str_score: it scores the certificate key's
// algorithm and size. testssl's KEY_EXCH_SCORE is a running minimum across every
// server certificate, so for a dual-cert server we take the weakest key — e.g. a
// 256-bit EC key alone scores 100, but an RSA-2048 companion cert drops it to 90.
func keyExchangeScore(in Input) int {
	keys := in.Keys
	if len(keys) == 0 {
		if !in.CertRetrieved || in.KeyBits == 0 {
			return 100
		}
		keys = []KeyInfo{{Type: in.KeyType, Bits: in.KeyBits}}
	}
	score := 100
	for _, k := range keys {
		if sc := keyScoreFor(k.Type, k.Bits); sc < score {
			score = sc
		}
	}
	return score
}

// keyScoreFor scores a single key by testssl's set_key_str_score thresholds.
func keyScoreFor(keyType string, size int) int {
	if size == 0 {
		return 100
	}
	switch keyType {
	case "EC", "EdDSA":
		switch {
		case size < 110:
			return 20
		case size < 123:
			return 40
		case size < 163:
			return 80
		case size < 225:
			return 90
		}
	case "RSA", "DSA", "DH":
		switch {
		case size < 512:
			return 20
		case size < 1024:
			return 40
		case size < 2048:
			return 80
		case size < 4096:
			return 90
		}
	}
	return 100
}

// cipherStrengthScore mirrors Category 3: it scores the best and worst symmetric
// key sizes across all offered ciphers and applies the <112-bit F cap.
func cipherStrengthScore(in Input, caps *capState) int {
	if len(in.CipherBits) == 0 {
		return 0
	}
	best, worst := 0, 1<<30
	for _, b := range in.CipherBits {
		if b > best {
			best = b
		}
		if b < worst {
			worst = b
		}
	}
	if worst < 112 {
		caps.setCap("F", "Using cipher suites weaker than 112 bits")
	}

	var bestScore int
	switch {
	case best >= 256:
		bestScore = 100
	case best >= 128:
		bestScore = 80
	default:
		bestScore = 20
	}
	var worstScore int
	switch {
	case worst >= 256:
		worstScore = 100
	case worst >= 128:
		worstScore = 80
	case worst > 0:
		worstScore = 20
	default:
		worstScore = 0
	}
	return (bestScore + worstScore) / 2
}

// letterForScore maps a final score to the pre-cap letter grade.
func letterForScore(score int) string {
	switch {
	case score >= 80:
		return "A"
	case score >= 65:
		return "B"
	case score >= 50:
		return "C"
	case score >= 35:
		return "D"
	case score >= 20:
		return "E"
	default:
		return "F"
	}
}

// applyCap clamps the pre-cap grade to the cap, or promotes a flawless A to
// A+/A-.
func applyCap(preCap, cap string, nWarnings int) string {
	if cap != "" && !(preCap > cap) { // preCap not better than the cap
		return cap
	}
	if cap == "" && preCap == "A" {
		if nWarnings == 0 {
			return "A+"
		}
		return "A-"
	}
	return preCap
}

func sortedReasons(reasons []string) []string {
	out := sortedUnique(reasons)
	// testssl sorts reasons in reverse so the most restrictive (F/T/M) show
	// first; a reverse lexical sort of "Grade capped to X." does that well
	// enough since F>E>...>A and T,M sort after the letters.
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out
}

func sortedUnique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
