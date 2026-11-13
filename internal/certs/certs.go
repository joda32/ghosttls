// Package certs embeds the five CA trust stores testssl ships
// (Mozilla/Microsoft/Apple/Java/Linux) and exposes them as x509.CertPools for
// chain verification, replacing testssl's `openssl verify -CAfile etc/*.pem`
// loop (testssl.sh determine_trust L8108).
package certs

import (
	"crypto/x509"
	_ "embed"
	"fmt"
)

//go:embed data/Mozilla.pem
var mozillaPEM []byte

//go:embed data/Microsoft.pem
var microsoftPEM []byte

//go:embed data/Apple.pem
var applePEM []byte

//go:embed data/Java.pem
var javaPEM []byte

//go:embed data/Linux.pem
var linuxPEM []byte

// Store is one named CA bundle and its pool.
type Store struct {
	Name string
	Pool *x509.CertPool
	// GradePenalty is false for stores excluded from grade capping (testssl
	// excludes Java from the trust-failure grade penalty, L8215).
	GradePenalty bool
}

// Stores holds all five trust stores in testssl's order.
type Stores []Store

// Load parses the embedded bundles into pools.
func Load() (Stores, error) {
	defs := []struct {
		name    string
		pem     []byte
		penalty bool
	}{
		{"Mozilla", mozillaPEM, true},
		{"Microsoft", microsoftPEM, true},
		{"Apple", applePEM, true},
		{"Java", javaPEM, false},
		{"Linux", linuxPEM, true},
	}
	var out Stores
	for _, d := range defs {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(d.pem) {
			return nil, fmt.Errorf("certs: failed to parse %s bundle", d.name)
		}
		out = append(out, Store{Name: d.name, Pool: pool, GradePenalty: d.penalty})
	}
	return out, nil
}
