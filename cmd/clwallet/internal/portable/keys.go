// Package portable shares wallet file formats between desktop and mobile.
package portable

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"

	"filippo.io/age"
	"github.com/AlgoNode/tealgo-cryptolab/wallet"
)

const workFactor = 18

func EncryptKey(sk crypto.Signer, pass string) ([]byte, error) {
	recipient, err := age.NewScryptRecipient(pass)
	if err != nil {
		return nil, err
	}
	recipient.SetWorkFactor(workFactor)
	der, err := x509.MarshalPKCS8PrivateKey(sk)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	var buf bytes.Buffer
	writer, err := age.Encrypt(&buf, recipient)
	if err != nil {
		return nil, err
	}
	if _, err = writer.Write(der); err != nil {
		return nil, err
	}
	if err = writer.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func DecryptKey(encrypted []byte, pass string) (crypto.Signer, error) {
	identity, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, err
	}
	identity.SetMaxWorkFactor(workFactor)
	r, err := age.Decrypt(bytes.NewReader(encrypted), identity)
	if err != nil {
		return nil, errors.New("cannot unlock key, check passphrase and key file")
	}
	// Read through the authenticated end of the age payload before parsing.
	der, err := io.ReadAll(io.LimitReader(r, 4097))
	defer clear(der)
	if err != nil || len(der) > 4096 {
		return nil, errors.New("invalid encrypted key data")
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("invalid PKCS#8 key")
	}
	switch k := key.(type) {
	case *mldsa.PrivateKey:
		if p := k.PublicKey().Parameters(); p == mldsa.MLDSA44() || p == mldsa.MLDSA65() {
			return k, nil
		}
	case ed25519.PrivateKey:
		return k, nil
	}
	return nil, errors.New("unsupported signing key")
}

func PublicPEM(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

func ParseJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New("invalid JSON file")
	}
	// Match the SDK's field names, order and values. This also rejects
	// duplicate keys and silently truncated fixed-length genesis arrays.
	canonical, err := json.Marshal(v)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, data) != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return errors.New("expected a canonical wallet JSON file")
	}
	return nil
}

type Policy struct {
	Address string
	Config  wallet.Config
}

func ParsePolicy(data []byte) (Policy, *wallet.Wallet, error) {
	var p Policy
	if err := ParseJSON(data, &p); err != nil {
		return p, nil, err
	}
	w, err := wallet.New(p.Config)
	if err != nil {
		return p, nil, err
	}
	if p.Address != w.Address().String() {
		return p, nil, errors.New("policy address differs from compiled wallet")
	}
	return p, w, nil
}
