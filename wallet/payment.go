package wallet

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

const maxFee = 10000 // enforced by all four templates

// MinimumFee returns the standalone floor in microAlgos on the pinned AVM
// 14 profile. The SDK's ordinary payment estimator omits LogicSig surcharges.
// Program and arguments each have their own 1,000-byte allowance.
func (w *Wallet) MinimumFee() types.MicroAlgos {
	return w.minimumFee(1, 0)
}

func (w *Wallet) minimumFee(count, otherProgramBytes int) types.MicroAlgos {
	total := 0
	for _, n := range w.argSizes {
		total += n
	}
	return poolFee(count, len(w.program)+otherProgramBytes, total)
}

// Payment builds a standalone payment using cached suggested parameters.
// A flat fee must satisfy both limits. With per-byte pricing, account for
// the whole signed transaction, including all keys and signatures.
func (w *Wallet) Payment(to types.Address, amount uint64, note []byte, sp types.SuggestedParams) (types.Transaction, error) {
	if !bytes.Equal(sp.GenesisHash, w.genesis[:]) {
		return types.Transaction{}, errors.New("wallet: wrong genesis hash")
	}
	if sp.MinFee != 0 && sp.MinFee != 1000 {
		return types.Transaction{}, errors.New("wallet: unsupported network minimum fee")
	}
	perByte := types.MicroAlgos(0)
	if !sp.FlatFee {
		perByte = sp.Fee
		sp.FlatFee = true
		sp.Fee = w.MinimumFee()
	}
	tx, err := transaction.MakePaymentTxn(w.address.String(), to.String(), amount, bytes.Clone(note), "", sp)
	if err != nil {
		return types.Transaction{}, err
	}
	if err = w.Check(tx); err != nil {
		return types.Transaction{}, err
	}
	if perByte > 0 {
		args := make([][]byte, len(w.argSizes))
		for i, n := range w.argSizes {
			if n != 0 {
				args[i] = make([]byte, n)
			}
		}
		// All allowed fees occupy the same number of MessagePack bytes.
		size := types.MicroAlgos(len(msgpack.Encode(types.SignedTxn{Txn: tx, Lsig: types.LogicSig{Logic: w.program, Args: args}})))
		if perByte > maxFee/size {
			return types.Transaction{}, errors.New("wallet: per-byte fee exceeds template limit")
		}
		tx.Fee = max(tx.Fee, perByte*size)
	}
	return tx, nil
}

// Check validates the network, sender, standalone payment shape and fee.
// The caller reviews the recipient, amount, note and validity rounds.
// Offline checks cannot establish the current round or available balance.
func (w *Wallet) Check(tx types.Transaction) error {
	if len(w.program) == 0 || tx.Sender != w.address || tx.GenesisHash != w.genesis {
		return errors.New("wallet: wrong wallet or network")
	}
	if tx.Type != types.PaymentTx || tx.Receiver == (types.Address{}) {
		return errors.New("wallet: expected payment to a nonzero address")
	}
	if tx.Group != (types.Digest{}) || tx.RekeyTo != (types.Address{}) || tx.CloseRemainderTo != (types.Address{}) {
		return errors.New("wallet: grouping, rekey and close are unsupported")
	}
	if tx.LastValid < tx.FirstValid || tx.LastValid-tx.FirstValid > 1000 {
		return errors.New("wallet: invalid validity window")
	}
	if len(tx.GenesisID) > 128 {
		return errors.New("wallet: genesis ID exceeds 128 bytes")
	}
	if len(tx.Note) > 1024 {
		return errors.New("wallet: payment note exceeds 1024 bytes")
	}
	if tx.Fee < w.MinimumFee() || tx.Fee > maxFee {
		return fmt.Errorf("wallet: fee must be between %d and %d microAlgos", w.MinimumFee(), maxFee)
	}
	// Reject fields from other transaction types even if Type says pay.
	pay := types.Transaction{Type: types.PaymentTx, Header: tx.Header, PaymentTxnFields: tx.PaymentTxnFields}
	if !bytes.Equal(msgpack.Encode(pay), msgpack.Encode(tx)) {
		return errors.New("wallet: unexpected non-payment fields")
	}
	return nil
}

// Encode validates a payment and returns its canonical unsigned MessagePack.
func (w *Wallet) Encode(tx types.Transaction) ([]byte, error) {
	if err := w.Check(tx); err != nil {
		return nil, err
	}
	return msgpack.Encode(tx), nil
}

// Decode accepts exactly one canonical unsigned payment for this wallet.
func (w *Wallet) Decode(raw []byte) (types.Transaction, error) {
	var tx types.Transaction
	if len(raw) == 0 || len(raw) > 4096 {
		return tx, errors.New("wallet: invalid payment size")
	}
	if err := msgpack.Decode(raw, &tx); err != nil {
		return types.Transaction{}, fmt.Errorf("wallet: decode payment: %w", err)
	}
	if !bytes.Equal(raw, msgpack.Encode(tx)) {
		return types.Transaction{}, errors.New("wallet: noncanonical or trailing payment data")
	}
	if err := w.Check(tx); err != nil {
		return types.Transaction{}, err
	}
	return tx, nil
}
