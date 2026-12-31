package wallet_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/AlgoNode/tealgo-cryptolab/wallet"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

const relayed = "pledgeFor(pay,uint64,byte[])uint64"

// The program is the one of the first CL15 campaigns, byte for byte.
func TestRelayProgram(t *testing.T) {
	var payer types.Address
	var value [32]byte
	for i := range 32 {
		payer[i], value[i] = byte(1+i), byte(101+i)
	}
	program, addr, err := wallet.RelayProgram(42, payer, relayed, value)
	if err != nil {
		t.Fatal(err)
	}
	const want = "430117221c450850ef4ff0d3900615a9d414ad69019d25c5db5a76011017f94d"
	if got := sha256.Sum256(program); hex.EncodeToString(got[:]) != want || addr == (types.Address{}) {
		t.Fatalf("%d bytes, %x", len(program), got)
	}
	for _, method := range []string{"", "pledgeFor", "pledgeFor(uint64)uint64", "f(pay,uint64,byte[],address)uint64", "f(pay,uint64,byte[])", "f g(pay,uint64,byte[])uint64", "f(pay,uint64,byte[])uint64\n"} {
		if _, _, err := wallet.RelayProgram(42, payer, method, value); err == nil {
			t.Errorf("accepted %q", method)
		}
	}
	if _, _, err := wallet.RelayProgram(0, payer, relayed, value); err == nil {
		t.Error("accepted no app")
	}
	if _, _, err := wallet.RelayProgram(42, types.Address{}, relayed, value); err == nil {
		t.Error("accepted no payer")
	}
}

func TestRelay(t *testing.T) {
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	var keys [3]*mldsa.PrivateKey
	for i, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA65()} {
		sk, err := mldsa.NewPrivateKey(params, bytes.Repeat([]byte{byte(i + 1)}, 32))
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = sk
	}
	good := wallet.RelayedCall{GenesisID: "sandbox-v1", App: 42, Method: relayed, Slot: 2, Value: [32]byte{5}, Amount: 300000, First: 100, Last: 110}
	for i, mode := range []wallet.Mode{wallet.Pay44, wallet.Pay65, wallet.Hybrid} {
		cfg := wallet.Config{Mode: mode, GenesisHash: types.Digest{7}, Owners: [][]byte{keys[i].PublicKey().Bytes()}}
		if mode == wallet.Hybrid {
			cfg.Ed25519 = ed.Public().(ed25519.PublicKey)
		}
		w, err := wallet.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		r, err := w.Relay(good)
		if err != nil {
			t.Fatal(err)
		}
		// Written out, so that every other field is known to be empty.
		program, caller, err := wallet.RelayProgram(42, w.Address(), relayed, good.Value)
		if err != nil {
			t.Fatal(err)
		}
		fee, ok := wallet.RelayFee(mode, uint64(len(w.Program())), len(program))
		header := types.Header{GenesisID: "sandbox-v1", GenesisHash: types.Digest{7}, FirstValid: 100, LastValid: 110}
		want := []types.Transaction{
			{Type: types.PaymentTx, Header: header, PaymentTxnFields: types.PaymentTxnFields{Receiver: crypto.GetApplicationAddress(42), Amount: 300000}},
			{Type: types.ApplicationCallTx, Header: header, ApplicationFields: types.ApplicationFields{ApplicationCallTxnFields: types.ApplicationCallTxnFields{
				ApplicationID:   42,
				ApplicationArgs: [][]byte{{0xd8, 0x19, 0xe2, 0x6c}, {0, 0, 0, 0, 0, 0, 0, 2}, append([]byte{0, 32}, good.Value[:]...)},
			}}},
		}
		want[0].Sender, want[0].Fee, want[1].Sender = w.Address(), fee, caller
		id, err := crypto.ComputeGroupID(want)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		for j, tx := range r.Group() {
			want[j].Group = id
			if !bytes.Equal(msgpack.Encode(tx), msgpack.Encode(want[j])) {
				t.Fatalf("%s transaction %d is\n%+v and not\n%+v", mode, j, tx, want[j])
			}
		}
		// A copy cannot reach what is signed.
		copied := r.Group()
		copied[0].Receiver = types.Address{1}
		copied[1].ApplicationArgs[1][7] = 9
		if r.Group()[1].ApplicationArgs[1][7] != 2 || r.PaymentID() != crypto.GetTxID(want[0]) {
			t.Fatal("the group changed")
		}
		for _, text := range []string{"Network sandbox-v1", "300000 microAlgos to app 42", crypto.GetApplicationAddress(42).String(), "Rounds 100 through 110", relayed + " with slot 2", r.PaymentID()} {
			if !strings.Contains(r.Summary(), text) {
				t.Errorf("the summary lacks %q:\n%s", text, r.Summary())
			}
		}
		a, err := r.Sign(keys[i])
		if err != nil || r.Verify(a) != nil {
			t.Fatal(err)
		}
		approvals := []wallet.Approval{a}
		if mode == wallet.Hybrid {
			if _, err := r.Assemble(a); err == nil {
				t.Fatal("one key was enough")
			}
			b, err := r.Sign(ed)
			if err != nil {
				t.Fatal(err)
			}
			approvals = append(approvals, b)
		}
		raw, err := r.Assemble(approvals...)
		if err != nil {
			t.Fatal(err)
		}
		dec := msgpack.NewDecoder(bytes.NewReader(raw))
		var pay, call types.SignedTxn
		if dec.Decode(&pay) != nil || dec.Decode(&call) != nil || len(raw) != len(msgpack.Encode(pay))+len(msgpack.Encode(call)) ||
			!bytes.Equal(pay.Lsig.Logic, w.Program()) || !bytes.Equal(call.Lsig.Logic, program) || len(call.Lsig.Args) != 0 ||
			!bytes.Equal(msgpack.Encode(pay.Txn), msgpack.Encode(want[0])) || !bytes.Equal(msgpack.Encode(call.Txn), msgpack.Encode(want[1])) {
			t.Fatal("assembled another group")
		}
		// The standalone methods still refuse the grouped payment, and an
		// approval of the group is none for the payment alone.
		alone := want[0]
		if _, err := w.Sign(alone, keys[i]); err == nil {
			t.Fatal("signed a group")
		}
		alone.Group = types.Digest{}
		a.TxID = crypto.GetTxID(alone)
		if w.Check(alone) != nil || w.Verify(alone, a) == nil {
			t.Fatal("the approval holds without the group")
		}
		for name, change := range map[string]func(*wallet.RelayedCall){
			"network":     func(c *wallet.RelayedCall) { c.GenesisID = "" },
			"two lines":   func(c *wallet.RelayedCall) { c.GenesisID = "a\nPay 0 microAlgos" },
			"app":         func(c *wallet.RelayedCall) { c.App = 0 },
			"method":      func(c *wallet.RelayedCall) { c.Method = "drain(pay,uint64,byte[],address)void" },
			"amount":      func(c *wallet.RelayedCall) { c.Amount = 0 },
			"first round": func(c *wallet.RelayedCall) { c.First = 0 },
			"last round":  func(c *wallet.RelayedCall) { c.Last = 99 },
			"window":      func(c *wallet.RelayedCall) { c.Last = 1101 },
		} {
			c := good
			change(&c)
			if r, err := w.Relay(c); err == nil || r != nil {
				t.Errorf("accepted another %s", name)
			}
		}
		for name, change := range map[string]func(*wallet.RelayedCall){
			"network": func(c *wallet.RelayedCall) { c.GenesisID = "other" },
			"app":     func(c *wallet.RelayedCall) { c.App++ },
			"method":  func(c *wallet.RelayedCall) { c.Method = "other(pay,uint64,byte[])uint64" },
			"slot":    func(c *wallet.RelayedCall) { c.Slot++ },
			"value":   func(c *wallet.RelayedCall) { c.Value[31]++ },
			"amount":  func(c *wallet.RelayedCall) { c.Amount++ },
			"rounds":  func(c *wallet.RelayedCall) { c.Last++ },
		} {
			c := good
			change(&c)
			other, err := w.Relay(c)
			if err != nil {
				t.Fatal(name, err)
			}
			a := approvals[0]
			if other.Verify(a) == nil {
				t.Errorf("approved another %s", name)
			}
			if a.TxID = other.PaymentID(); other.Verify(a) == nil {
				t.Errorf("the signature holds for another %s", name)
			}
		}
	}
	var none *wallet.Relayed
	for _, r := range []*wallet.Relayed{none, {}} {
		if _, err := r.Sign(keys[0]); err == nil || r.Verify(wallet.Approval{}) == nil || r.PaymentID() != "" || r.Summary() != "" {
			t.Fatal("an empty group")
		}
		if _, err := r.Assemble(); err == nil {
			t.Fatal("assembled nothing")
		}
	}
	quorum, err := wallet.New(wallet.Config{Mode: wallet.Quorum, GenesisHash: types.Digest{7}, Threshold: 1, Owners: [][]byte{keys[1].PublicKey().Bytes()}})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []*wallet.Wallet{nil, {}, quorum} {
		if _, err := w.Relay(good); err == nil {
			t.Fatal("no such policy")
		}
	}
	for _, size := range []uint64{0, 1388, 1390, 1391, 1393} {
		if _, ok := wallet.RelayFee(wallet.Pay44, size, 100); ok {
			t.Fatal(size)
		}
	}
	if _, ok := wallet.RelayFee(wallet.Quorum, 1389, 100); ok {
		t.Fatal("quorum")
	}
}
