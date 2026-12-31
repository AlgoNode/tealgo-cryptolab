//go:build go1.27

package ledger_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strconv"
	"testing"

	"github.com/AlgoNode/tealgo-cryptolab"
	"github.com/AlgoNode/tealgo/tealtest"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

func TestCryptoLabPayments(t *testing.T) {
	n := tealtest.Start(t)
	r := n.Account(t, 500000)
	ctx := context.Background()
	const domain = "CryptoLab/pay/v1"
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	literal := func(b []byte) string { return fmt.Sprintf("0x%x", b) }
	for _, test := range []struct {
		name string
		m    int
	}{{"pay44", 0}, {"pay65", 0}, {"hybrid", 0}, {"quorum", 1}, {"quorum", 2}, {"quorum", 3}} {
		name := test.name
		if test.m > 0 {
			name += strconv.Itoa(test.m)
		}
		t.Run(name, func(t *testing.T) {
			param := mldsa.MLDSA65()
			if test.name == "pay44" {
				param = mldsa.MLDSA44()
			}
			var keys []*mldsa.PrivateKey
			var owners []byte
			for i := range 4 {
				k := must[*mldsa.PrivateKey](t)(mldsa.NewPrivateKey(param, bytes.Repeat([]byte{byte(i + 1)}, mldsa.PrivateKeySize)))
				keys = append(keys, k)
				h := sha256.Sum256(k.PublicKey().Bytes())
				owners = append(owners, h[:]...)
			}
			defs := map[string]string{"OWNER": literal(keys[0].PublicKey().Bytes())}
			if test.name == "hybrid" {
				defs["EDKEY"] = literal(ed.Public().(ed25519.PublicKey))
			}
			if test.m > 0 {
				defs = map[string]string{"OWNERS": literal(owners), "M": strconv.Itoa(test.m)}
			}
			prog := tealtest.Build(t, labDir+test.name+".go", defs).Files["program.bin"]
			ls := must[crypto.LogicSigAccount](t)(crypto.MakeLogicSigAccountEscrowChecked(prog, nil))
			addr := must[types.Address](t)(ls.Address())
			n.Pay(t, addr, 10000000)
			sp := must[types.SuggestedParams](t)(n.Algod.SuggestedParams().Do(ctx))
			sp.FlatFee = true
			arglen := 3309
			cases := []string{"under", "changed", "context", "signature", "rekey", "close", "fee"}
			if test.name == "pay44" {
				arglen = 2420
			}
			if test.name == "hybrid" {
				arglen += 64
				cases = append(cases, "ed")
			}
			if test.m > 0 {
				arglen = test.m * (1953 + 3309)
				cases = append(cases, "index", "missing")
				if test.m > 1 {
					cases = append(cases, "duplicate")
				}
			}
			fee := int(sp.MinFee) + (max(0, len(prog)-1000)+max(0, arglen-1000)+9)/10
			for _, which := range append(cases, "good") {
				sp.Fee = types.MicroAlgos(fee)
				if which == "under" {
					sp.Fee--
				}
				if which == "fee" {
					sp.Fee = 10001
				}
				tx := must[types.Transaction](t)(transaction.MakePaymentTxn(addr.String(), r.Address.String(), 123456, nil, "", sp))
				if which == "rekey" {
					tx.RekeyTo = r.Address
				}
				if which == "close" {
					tx.CloseRemainderTo = r.Address
				}
				id := crypto.TransactionID(tx)
				ctxName := domain
				if which == "context" {
					ctxName = "CryptoLab/action/v1"
				}
				sign := func(i int) []byte { return must[[]byte](t)(keys[i].Sign(nil, id, &mldsa.Options{Context: ctxName})) }
				var args [][]byte
				if test.m > 0 {
					args = make([][]byte, 6)
					for i, index := range []int{3, 0, 2}[:test.m] {
						args[2*i] = append([]byte{byte(index)}, keys[index].PublicKey().Bytes()...)
						args[2*i+1] = sign(index)
					}
					switch which {
					case "index":
						args[0][0] = 1
					case "duplicate":
						args[2], args[3] = args[0], args[1]
					case "missing":
						args[1] = nil
					case "signature":
						args[1][0] ^= 1
					}
				} else {
					args = [][]byte{sign(0)}
					if which == "signature" {
						args[0][0] ^= 1
					}
					if test.name == "hybrid" {
						args = append(args, ed25519.Sign(ed, append([]byte(domain), id...)))
					}
					if which == "ed" {
						args[1][0] ^= 1
					}
				}
				if which == "changed" {
					tx.Amount++
				}
				signed := types.SignedTxn{Txn: tx, Lsig: types.LogicSig{Logic: prog, Args: args}}
				resp, err := n.Algod.SimulateTransaction(models.SimulateRequest{TxnGroups: []models.SimulateRequestTransactionGroup{{Txns: []types.SignedTxn{signed}}}}).Do(ctx)
				if err != nil {
					t.Fatalf("%s %.220s", which, err)
				}
				res := resp.TxnGroups[0]
				if which != "good" {
					if res.FailureMessage == "" {
						t.Fatalf("accepted %s", which)
					}
					continue
				}
				if res.FailureMessage != "" {
					t.Fatalf("%.240s", res.FailureMessage)
				}
				used := res.TxnResults[0].LogicSigBudgetConsumed
				if used == 0 || used > 20000 {
					t.Fatal(used)
				}
				t.Logf("program=%d args=%d fee=%d consumed=%d", len(prog), arglen, fee, used)
				account := must[crypto.LogicSigAccount](t)(crypto.MakeLogicSigAccountEscrowChecked(prog, args))
				var g transaction.AtomicTransactionComposer
				if err := g.AddTransaction(transaction.TransactionWithSigner{Txn: tx, Signer: transaction.LogicSigAccountTransactionSigner{LogicSigAccount: account}}); err != nil {
					t.Fatal(err)
				}
				done, err := g.Execute(n.Algod, ctx, 4)
				if err != nil || done.ConfirmedRound == 0 {
					t.Fatalf("payment: %v", err)
				}
			}
		})
	}
}

func TestCryptoLabAction(t *testing.T) {
	n := tealtest.Start(t)
	user := n.Account(t, 100_000_000)
	key := must[*mldsa.PrivateKey](t)(mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{6}, mldsa.PrivateKeySize)))
	pk := key.PublicKey().Bytes()
	c := tealtest.Build(t, labDir+"action.go", nil)
	a := labApp{must[*tealtest.App](t)(n.Create(c, user, "create", sha256.Sum256(pk))), t, user}
	sp := must[types.SuggestedParams](t)(n.Algod.SuggestedParams().Do(context.Background()))
	otherSender := a
	otherSender.sender = n.Account(t, 100_000_000)
	otherApp := labApp{must[*tealtest.App](t)(n.Create(c, user, "create", sha256.Sum256(pk))), t, user}
	digest := sha256.Sum256([]byte("test action"))
	for nonce := range uint64(2) {
		input := binary.BigEndian.AppendUint64(bytes.Clone(sp.GenesisHash), a.ID)
		input = append(input, user.Address[:]...)
		input = binary.BigEndian.AppendUint64(input, nonce)
		sig := must[[]byte](t)(key.Sign(nil, append(input, digest[:]...), &mldsa.Options{Context: "CryptoLab/action/v1"}))
		if nonce == 0 {
			otherSender.reject(11000, "record", nonce, digest, sig, pk)
			otherApp.reject(11000, "record", nonce, digest, sig, pk)
		}
		a.reject(11000, "record", nonce, [32]byte{}, sig, pk)
		a.reject(11000, "record", nonce, digest, sig, [1952]byte{})
		a.call(11000, "record", nonce, digest, sig, pk)
		a.reject(11000, "record", nonce, digest, sig, pk)
		if !bytes.Equal(a.Global(t, "latest").([]byte), digest[:]) || a.Global(t, "next") != nonce+1 {
			t.Fatal("action state")
		}
	}
}

func TestCryptoLabHybridAction(t *testing.T) {
	n := tealtest.Start(t)
	user := n.Account(t, 100_000_000)
	key := must[*mldsa.PrivateKey](t)(mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{6}, 32)))
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	pk, ep := key.PublicKey().Bytes(), ed.Public().(ed25519.PublicKey)
	pair := must[[32]byte](t)(cryptolab.HybridPair(key.PublicKey(), ep))
	c := tealtest.Build(t, labDir+"joint.go", nil)
	a := labApp{must[*tealtest.App](t)(n.Create(c, user, "create", pair)), t, user}
	sp := must[types.SuggestedParams](t)(n.Algod.SuggestedParams().Do(context.Background()))
	other := a
	other.sender = n.Account(t, 10_000_000)
	req := cryptolab.HybridAction{Genesis: [32]byte(sp.GenesisHash), App: a.ID, Sender: user.Address, Pair: pair, Digest: sha256.Sum256([]byte("joint action"))}
	const fee = 13000
	for nonce := range uint64(2) {
		req.Nonce = nonce
		sig, es, err := req.Sign(key, ed)
		if err != nil {
			t.Fatal(err)
		}
		args := []any{nonce, req.Digest, sig, pk, es, []byte(ep)}
		other.reject(fee, "record", args...)
		a.reject(fee, "record", nonce, req.Digest, sig, pk, [64]byte{}, []byte(ep))
		a.reject(fee, "record", nonce, req.Digest, [3309]byte{}, pk, es, []byte(ep))
		a.reject(fee, "record", nonce, req.Digest, sig, pk, es, [32]byte{})
		a.call(fee, "record", args...)
		a.reject(fee, "record", args...)
		if a.Global(t, "next") != nonce+1 || !bytes.Equal(a.Global(t, "latest").([]byte), req.Digest[:]) {
			t.Fatal("action state")
		}
	}
}
