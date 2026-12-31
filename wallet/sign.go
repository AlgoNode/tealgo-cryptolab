package wallet

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"

	algo "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

const domain = "CryptoLab/pay/v1"

// Approval is a detachable signature, suitable for JSON transport. Index is
// the zero-based ML-DSA owner position. Hybrid uses index 1 for Ed25519.
// A complete set authorizes broadcast of this exact transaction.
type Approval struct {
	TxID      string
	Index     int
	Signature []byte
}

// Sign checks the payment and signs its SDK transaction ID. The signer may
// be an ML-DSA key or the hybrid Ed25519 key. Private keys never enter the
// approval. Review the decoded payment before calling Sign.
func (w *Wallet) Sign(tx types.Transaction, signer crypto.Signer) (Approval, error) {
	if err := w.Check(tx); err != nil {
		return Approval{}, err
	}
	return w.signPayment(tx, signer)
}

// Only for a payment checked by Check or built by Relay.
func (w *Wallet) signPayment(tx types.Transaction, signer crypto.Signer) (Approval, error) {
	switch k := signer.(type) {
	case nil:
		return Approval{}, errors.New("wallet: missing signer")
	case *mldsa.PrivateKey:
		if k == nil {
			return Approval{}, errors.New("wallet: missing ML-DSA key")
		}
	case ed25519.PrivateKey:
		if len(k) != ed25519.PrivateKeySize {
			return Approval{}, errors.New("wallet: malformed Ed25519 key")
		}
	}
	index := -1
	message := algo.TransactionID(tx)
	var opts crypto.SignerOpts = &mldsa.Options{Context: domain}
	switch pub := signer.Public().(type) {
	case *mldsa.PublicKey:
		for i, key := range w.owners {
			if pub != nil && key.Equal(pub) {
				index = i
				break
			}
		}
	case ed25519.PublicKey:
		if w.ed != nil && bytes.Equal(pub, w.ed) {
			index = 1
			message = append([]byte(domain), message...)
			opts = crypto.Hash(0)
		}
	}
	if index < 0 {
		return Approval{}, errors.New("wallet: unregistered signer")
	}
	sig, err := signer.Sign(rand.Reader, message, opts)
	if err != nil {
		return Approval{}, fmt.Errorf("wallet: sign: %w", err)
	}
	a := Approval{TxID: algo.GetTxID(tx), Index: index, Signature: bytes.Clone(sig)}
	if err = w.verifyPayment(tx, a); err != nil {
		return Approval{}, err
	}
	return a, nil
}

// Verify authenticates one approval against the local policy and payment.
// The claimed TxID is only a label. Verification always recomputes the digest.
func (w *Wallet) Verify(tx types.Transaction, a Approval) error {
	if err := w.Check(tx); err != nil {
		return err
	}
	return w.verifyPayment(tx, a)
}

func (w *Wallet) verifyPayment(tx types.Transaction, a Approval) error {
	if a.TxID != algo.GetTxID(tx) {
		return errors.New("wallet: approval for another payment")
	}
	id := algo.TransactionID(tx)
	if w.ed != nil && a.Index == 1 {
		if !ed25519.Verify(w.ed, append([]byte(domain), id...), a.Signature) {
			return errors.New("wallet: invalid Ed25519 approval")
		}
		return nil
	}
	if a.Index < 0 || a.Index >= len(w.owners) {
		return errors.New("wallet: unknown approval index")
	}
	key := w.owners[a.Index]
	if err := mldsa.Verify(key, id, a.Signature, &mldsa.Options{Context: domain}); err != nil {
		return fmt.Errorf("wallet: invalid approval from owner %d: %w", a.Index, err)
	}
	return nil
}

// Assemble verifies exactly Required distinct approvals in any order and
// returns a signed MessagePack transaction ready for algod.SendRawTransaction.
// It never contacts a network or broadcasts the payment.
func (w *Wallet) Assemble(tx types.Transaction, approvals ...Approval) ([]byte, error) {
	if err := w.Check(tx); err != nil {
		return nil, err
	}
	return w.assemblePayment(tx, approvals)
}

func (w *Wallet) assemblePayment(tx types.Transaction, approvals []Approval) ([]byte, error) {
	if len(approvals) != w.required {
		return nil, fmt.Errorf("wallet: need exactly %d approvals", w.required)
	}
	ordered := slices.Clone(approvals)
	slices.SortFunc(ordered, func(a, b Approval) int { return cmp.Compare(a.Index, b.Index) })
	args := make([][]byte, len(w.argSizes))
	for i, a := range ordered {
		if i > 0 && ordered[i-1].Index == a.Index {
			return nil, errors.New("wallet: duplicate approval")
		}
		if err := w.verifyPayment(tx, a); err != nil {
			return nil, err
		}
		if w.quorum {
			args[2*i] = append([]byte{byte(a.Index)}, w.owners[a.Index].Bytes()...)
			args[2*i+1] = a.Signature
		} else {
			args[i] = a.Signature
		}
	}
	account, err := algo.MakeLogicSigAccountEscrowChecked(w.program, args)
	if err != nil {
		return nil, err
	}
	_, raw, err := algo.SignLogicSigAccountTransaction(account, tx)
	return raw, err
}
