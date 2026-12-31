package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/AlgoNode/tealgo-cryptolab/cmd/clwallet/internal/portable"
	"github.com/AlgoNode/tealgo-cryptolab/cmd/clwallet/local"
	"github.com/AlgoNode/tealgo-cryptolab/wallet"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

func (c cli) generate(kind, out string, pipe bool) error {
	// Avoid pairing a new key with a stale public file. save also checks
	// both paths exclusively in case another writer races this check.
	for _, path := range []string{out, out + ".pub"} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("output %q already exists", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	var sk crypto.Signer
	var err error
	switch kind {
	case "mldsa44":
		sk, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case "mldsa65":
		sk, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case "ed25519":
		_, sk, err = ed25519.GenerateKey(rand.Reader)
	default:
		return errors.New("unknown key kind")
	}
	if err != nil {
		return err
	}
	pass, err := c.local().Password(pipe, true)
	if err != nil {
		return err
	}
	encrypted, err := portable.EncryptKey(sk, pass)
	if err != nil {
		return err
	}
	if err = save(out, encrypted); err != nil {
		return err
	}
	if err = savePublic(out+".pub", sk); err != nil {
		return fmt.Errorf("encrypted key saved, use public to recover its public key: %w", err)
	}
	fmt.Fprintf(c.out, "Created encrypted %s key %q and public key %q\n", kind, out, out+".pub")
	return nil
}

func savePublic(path string, key crypto.Signer) error {
	raw, err := portable.PublicPEM(key.Public())
	if err != nil {
		return err
	}
	return save(path, raw)
}

func (p policy) ownerPEM(i int) ([]byte, error) {
	if i == len(p.Config.Owners) && p.Config.Mode == wallet.Hybrid {
		return portable.PublicPEM(p.Config.Ed25519)
	}
	params := mldsa.MLDSA65()
	if p.Config.Mode == wallet.Pay44 {
		params = mldsa.MLDSA44()
	}
	pub, err := mldsa.NewPublicKey(params, p.Config.Owners[i])
	if err != nil {
		return nil, err
	}
	return portable.PublicPEM(pub)
}

// Require a single public key with no extra PEM blocks or embedded text.
func parsePublic(raw []byte) (crypto.PublicKey, error) {
	b, rest := pem.Decode(raw)
	invalid := errors.New("expected one canonical CryptoLab public key")
	if b == nil || b.Type != "PUBLIC KEY" || len(b.Headers) != 0 || len(rest) != 0 || !bytes.Equal(raw, pem.EncodeToMemory(b)) {
		return nil, invalid
	}
	key, err := x509.ParsePKIXPublicKey(b.Bytes)
	if err != nil {
		return nil, invalid
	}
	switch k := key.(type) {
	case *mldsa.PublicKey:
		if p := k.Parameters(); p == mldsa.MLDSA44() || p == mldsa.MLDSA65() {
			return k, nil
		}
	case ed25519.PublicKey:
		return k, nil
	}
	return nil, invalid
}

type policy portable.Policy

func loadWallet(name string) (policy, *wallet.Wallet, error) {
	p, w, err := local.LoadWallet(name)
	return policy(p), w, err
}

func makePolicy(mode, hash string, m int, names []string) (policy, error) {
	var p policy
	genesis, err := base64.StdEncoding.Strict().DecodeString(hash)
	if err != nil || len(genesis) != 32 {
		return p, errors.New("expected a base64-encoded 32-byte genesis hash")
	}
	if len(names) == 0 || len(names) > 128 {
		return p, errors.New("supply 1 to 128 public keys")
	}
	cfg := wallet.Config{GenesisHash: types.Digest(genesis), Mode: wallet.Mode(strings.ToLower(mode)), Threshold: m}
	for _, name := range names {
		b, err := read(name, 4096)
		if err != nil {
			return p, err
		}
		pub, err := parsePublic(b)
		if err != nil {
			return p, err
		}
		switch k := pub.(type) {
		case *mldsa.PublicKey:
			cfg.Owners = append(cfg.Owners, k.Bytes())
		case ed25519.PublicKey:
			if cfg.Ed25519 != nil {
				return p, errors.New("multiple Ed25519 keys")
			}
			cfg.Ed25519 = k
		}
	}
	w, err := wallet.New(cfg)
	if err != nil {
		return p, err
	}
	return policy{Address: w.Address().String(), Config: cfg}, nil
}
