// Package ledger exercises the wallet SDK against the pinned private node.
package ledger

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"fmt"
	"testing"

	_ "github.com/AlgoNode/tealgo-cryptolab/internal/nofallback"
	"github.com/AlgoNode/tealgo-cryptolab/wallet"
	"github.com/AlgoNode/tealgo/tealtest"
	algo "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

func must[T any](t *testing.T) func(T, error) T {
	t.Helper()
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func TestWalletPayments(t *testing.T) {
	node := tealtest.Start(t)
	receiver := node.Account(t, 500000)
	ctx := context.Background()
	params := func() types.SuggestedParams {
		return must[types.SuggestedParams](t)(node.Algod.SuggestedParams().Do(ctx))
	}
	for _, tc := range []struct {
		mode      wallet.Mode
		m, owners int
		fee       types.MicroAlgos
	}{
		{wallet.Pay44, 0, 1, 1181}, {wallet.Pay65, 0, 1, 1335}, {wallet.Hybrid, 0, 1, 1347},
		{wallet.Quorum, 1, 4, 1427}, {wallet.Quorum, 2, 4, 1953}, {wallet.Quorum, 3, 4, 2479},
		{wallet.Quorum, 3, 128, 2808},
	} {
		name := string(tc.mode)
		if tc.mode == wallet.Quorum {
			name = fmt.Sprintf("%d-of-%d", tc.m, tc.owners)
		}
		t.Run(name, func(t *testing.T) {
			cfg := wallet.Config{Mode: tc.mode, Threshold: tc.m, GenesisHash: types.Digest(params().GenesisHash)}
			scheme := mldsa.MLDSA65()
			if tc.mode == wallet.Pay44 {
				scheme = mldsa.MLDSA44()
			}
			var keys []crypto.Signer
			for i := range tc.owners {
				sk := must[*mldsa.PrivateKey](t)(mldsa.NewPrivateKey(scheme, bytes.Repeat([]byte{byte(i + 1)}, 32)))
				keys = append(keys, sk)
				cfg.Owners = append(cfg.Owners, sk.PublicKey().Bytes())
			}
			if tc.mode == wallet.Hybrid {
				ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
				keys = append(keys, ed)
				cfg.Ed25519 = ed.Public().(ed25519.PublicKey)
			}
			w := must[*wallet.Wallet](t)(wallet.New(cfg))
			if w.MinimumFee() != tc.fee {
				t.Fatal("fee", w.MinimumFee(), tc.fee)
			}
			node.Pay(t, w.Address(), 10000000)
			tx := must[types.Transaction](t)(w.Payment(receiver.Address, 123456, []byte("wallet test"), params()))
			request := must[[]byte](t)(w.Encode(tx))
			var approvals []wallet.Approval
			// Sign the portable request on independent instances in reverse order.
			for i := range w.Required() {
				offline := must[*wallet.Wallet](t)(wallet.New(cfg))
				payment := must[types.Transaction](t)(offline.Decode(request))
				if payment.Receiver != receiver.Address || payment.Amount != 123456 || payment.Fee != tc.fee {
					t.Fatal("unexpected payment")
				}
				approvals = append(approvals, must[wallet.Approval](t)(offline.Sign(payment, keys[len(keys)-1-i])))
			}
			raw := must[[]byte](t)(w.Assemble(tx, approvals...))
			var signed types.SignedTxn
			if err := msgpack.Decode(raw, &signed); err != nil {
				t.Fatal(err)
			}
			if signed.AuthAddr != (types.Address{}) || !bytes.Equal(signed.Lsig.Logic, w.Program()) {
				t.Fatal("wrong program")
			}
			id := must[string](t)(node.Algod.SendRawTransaction(raw).Do(ctx))
			if id != algo.GetTxID(tx) {
				t.Fatal("transaction ID", id)
			}
			result, err := transaction.WaitForConfirmation(node.Algod, id, 4, ctx)
			if err != nil || result.ConfirmedRound == 0 {
				t.Fatalf("confirmation: %v", err)
			}
			t.Logf("confirmed fee=%d bytes=%d", tx.Fee, len(raw))
		})
	}
}
