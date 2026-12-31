//go:build go1.27

package cryptolab

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/AlgoNode/tealgo-cryptolab/internal/enrollment"
)

const hybridDomain = "CryptoLab/hybrid/v1"

// HybridAction authorizes one operation at one account, app and network.
// Digest must bind every action parameter. Pair pins both enrolled keys.
type HybridAction struct {
	Genesis      [32]byte
	App          uint64
	Sender       [32]byte
	Nonce        uint64
	Pair, Digest [32]byte
}

// HybridPair validates the public keys under the payment wallet's enrollment
// policy and commits to them in ML-DSA-65, Ed25519 order.
func HybridPair(ml *mldsa.PublicKey, ed ed25519.PublicKey) ([32]byte, error) {
	if ml == nil || ml.Parameters() != mldsa.MLDSA65() || !enrollment.Ed25519(ed) {
		return digest{}, errors.New("expected ML-DSA-65 and Ed25519 keys")
	}
	raw := ml.Bytes()
	if !enrollment.MLDSAEncoding(raw, mldsa.MLDSA65().PublicKeySize()) {
		return digest{}, errors.New("invalid ML-DSA-65 owner")
	}
	return sha256.Sum256(append(raw, ed...)), nil
}

// Payload returns the ML-DSA message. Ed25519 also signs the domain prefix.
func (a HybridAction) Payload() []byte {
	p := binary.BigEndian.AppendUint64(a.Genesis[:], a.App)
	p = append(p, a.Sender[:]...)
	p = binary.BigEndian.AppendUint64(p, a.Nonce)
	p = append(p, a.Pair[:]...)
	return append(p, a.Digest[:]...)
}

// Sign produces the two signatures for hybrid.Action65.
func (a HybridAction) Sign(ml *mldsa.PrivateKey, ed ed25519.PrivateKey) (mlSig, edSig []byte, err error) {
	if ml == nil || len(ed) != ed25519.PrivateKeySize {
		return nil, nil, errors.New("invalid hybrid private keys")
	}
	pair, err := HybridPair(ml.PublicKey(), ed.Public().(ed25519.PublicKey))
	if err != nil || pair != a.Pair {
		return nil, nil, errors.New("hybrid key pair mismatch")
	}
	msg := a.Payload()
	sig, err := ml.Sign(nil, msg, &mldsa.Options{Context: hybridDomain})
	if err != nil {
		return nil, nil, err
	}
	return sig, ed25519.Sign(ed, append([]byte(hybridDomain), msg...)), nil
}

// Verify requires both signatures from the registered pair.
func (a HybridAction) Verify(ml *mldsa.PublicKey, ed ed25519.PublicKey, mlSig, edSig []byte) bool {
	pair, err := HybridPair(ml, ed)
	if err != nil || pair != a.Pair {
		return false
	}
	msg := a.Payload()
	return ed25519.Verify(ed, append([]byte(hybridDomain), msg...), edSig) &&
		mldsa.Verify(ml, msg, mlSig, &mldsa.Options{Context: hybridDomain}) == nil
}
