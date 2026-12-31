//go:build go1.27

package cryptolab

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestHybridEnrollment(t *testing.T) {
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	valid := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	for name, key := range map[string]ed25519.PublicKey{
		"missing":      nil,
		"short":        valid[:31],
		"long":         append(bytes.Clone(valid), 0),
		"zero":         make([]byte, 32),
		"identity":     append([]byte{1}, make([]byte, 31)...),
		"noncanonical": bytes.Repeat([]byte{0xff}, 32),
	} {
		if pair, err := HybridPair(ml.PublicKey(), key); err == nil || pair != (digest{}) {
			t.Errorf("accepted %s Ed25519 key", name)
		}
	}
	other, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []*mldsa.PublicKey{nil, other.PublicKey()} {
		if _, err := HybridPair(k, valid); err == nil {
			t.Error("accepted missing or wrong ML-DSA key")
		}
	}
	// Match wallet.New even if the ML-DSA parser accepts a zero-filled key.
	params := mldsa.MLDSA65()
	if zero, err := mldsa.NewPublicKey(params, make([]byte, params.PublicKeySize())); err == nil {
		if _, err := HybridPair(zero, valid); err == nil {
			t.Error("accepted uninitialized ML-DSA key")
		}
	}
}

func TestHybridVector(t *testing.T) {
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	ed := ed25519.NewKeyFromSeed(make([]byte, 32))
	ep := ed.Public().(ed25519.PublicKey)
	pair, err := HybridPair(ml.PublicKey(), ep)
	if err != nil {
		t.Fatal(err)
	}
	a := HybridAction{Genesis: digest{1}, App: 2, Sender: digest{3}, Nonce: 4, Pair: pair, Digest: digest{5}}
	sig, es, err := a.Sign(ml, ed)
	if err != nil || !a.Verify(ml.PublicKey(), ep, sig, es) {
		t.Fatal("sign", err)
	}
	fixed, err := ml.SignDeterministic(a.Payload(), &mldsa.Options{Context: "CryptoLab/hybrid/v1"})
	if err != nil || !a.Verify(ml.PublicKey(), ep, fixed, es) {
		t.Fatal("vector", err)
	}
	for h, want := range map[digest]string{
		pair:                       "93fe1616a4131f5acf2f6aa14fea1c7d6fecd25ee751bec860ab38b9980cca9b",
		sha256.Sum256(a.Payload()): "acc0daba97d2a3dd4519e1971bbba4fdc2b74cb5bd582a9b202b82591fccd131",
		sha256.Sum256(fixed):       "ad7b641f8867400eb38e1d369697c1bb395b278648be6aebc2b6af46512b392e",
		sha256.Sum256(es):          "7035c35c8f6c98463e51de18ae8069a414de32f33b3f19808660a3814c15346f",
	} {
		if hex.EncodeToString(h[:]) != want {
			t.Fatal(want)
		}
	}
	for i := range 6 {
		other := a
		switch i {
		case 0:
			other.Genesis[0]++
		case 1:
			other.App++
		case 2:
			other.Sender[0]++
		case 3:
			other.Nonce++
		case 4:
			other.Pair[0]++
		case 5:
			other.Digest[0]++
		}
		if other.Verify(ml.PublicKey(), ep, sig, es) {
			t.Fatal("accepted mutation", i)
		}
	}
	a.Pair[0]++
	if _, _, err := a.Sign(ml, ed); err == nil {
		t.Fatal("wrong keys")
	}
}
