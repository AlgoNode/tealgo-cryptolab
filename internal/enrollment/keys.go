// Package enrollment shares public-key policy between applications and wallets.
package enrollment

import (
	"bytes"
	"crypto/ed25519"

	"filippo.io/edwards25519"
)

// Ed25519 requires a canonical point outside the small-order subgroup.
func Ed25519(key ed25519.PublicKey) bool {
	if len(key) != ed25519.PublicKeySize {
		return false
	}
	p, err := new(edwards25519.Point).SetBytes(key)
	if err != nil || !bytes.Equal(p.Bytes(), key) {
		return false
	}
	return new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 0
}

// MLDSAEncoding checks size and rejects an uninitialized public key.
// The caller must also parse the key with crypto/mldsa.
func MLDSAEncoding(raw []byte, size int) bool {
	return len(raw) == size && !bytes.Equal(raw, make([]byte, size))
}
