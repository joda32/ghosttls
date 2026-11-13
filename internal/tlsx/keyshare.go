package tlsx

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
)

// keyShare is a generated ephemeral TLS 1.3 key share for one named group.
type keyShare struct {
	group uint16
	pub   []byte           // public key bytes as sent on the wire
	priv  *ecdh.PrivateKey // kept for an eventual shared-secret derivation
}

// ecdhCurve maps a named group to its crypto/ecdh curve, if we can generate a
// real key share for it. FFDHE and exotic groups return nil (we still advertise
// them in supported_groups, but only send key shares for ECDHE groups).
func ecdhCurve(group uint16) ecdh.Curve {
	switch group {
	case groupX25519:
		return ecdh.X25519()
	case groupSecp256r1:
		return ecdh.P256()
	case groupSecp384r1:
		return ecdh.P384()
	case groupSecp521r1:
		return ecdh.P521()
	default:
		return nil
	}
}

// generateKeyShare creates a fresh ephemeral key pair for the group. Returns an
// error for groups we cannot generate (caller should skip those).
func generateKeyShare(group uint16) (*keyShare, error) {
	curve := ecdhCurve(group)
	if curve == nil {
		return nil, fmt.Errorf("no ECDH curve for group 0x%04x", group)
	}
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key for group 0x%04x: %w", group, err)
	}
	return &keyShare{group: group, pub: priv.PublicKey().Bytes(), priv: priv}, nil
}
