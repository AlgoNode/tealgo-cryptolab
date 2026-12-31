package wallet_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"strings"
	"testing"

	"github.com/AlgoNode/tealgo-cryptolab/wallet"
	algo "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

var genesis = types.Digest{7}
var recipient = types.Address{9}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func secret(t *testing.T, id byte) *mldsa.PrivateKey {
	t.Helper()
	return must[*mldsa.PrivateKey](t)(mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{id}, mldsa.PrivateKeySize)))
}

func params() types.SuggestedParams {
	return types.SuggestedParams{FirstRoundValid: 1, LastRoundValid: 1001, MinFee: 1000, GenesisHash: bytes.Clone(genesis[:]), GenesisID: "fixture"}
}

func single(t *testing.T) (*wallet.Wallet, *mldsa.PrivateKey) {
	t.Helper()
	k := secret(t, 1)
	return must[*wallet.Wallet](t)(wallet.New(wallet.Config{Mode: wallet.Pay65, GenesisHash: genesis, Owners: [][]byte{k.PublicKey().Bytes()}})), k
}

func TestOfflineQuorum(t *testing.T) {
	a, b, c := secret(t, 1), secret(t, 2), secret(t, 3)
	cfg := wallet.Config{Mode: wallet.Quorum, GenesisHash: genesis, Threshold: 2, Owners: [][]byte{a.PublicKey().Bytes(), b.PublicKey().Bytes(), c.PublicKey().Bytes()}}
	saved := must[[]byte](t)(json.Marshal(cfg))
	w := must[*wallet.Wallet](t)(wallet.New(cfg))
	if got := w.Address().String(); got != "FVOBJK5FJJVGCYU4CT2HKE4BJDKRMBIWUAV76CHRBAFWN3SGXPAYBUV33E" {
		t.Fatalf("2 of 3 template address changed: %s", got)
	}
	cfg.Owners[0][0] ^= 1
	program := w.Program()
	program[0] ^= 1
	if bytes.Equal(program, w.Program()) {
		t.Fatal("mutable program")
	}
	note := []byte("invoice 8")
	tx := must[types.Transaction](t)(w.Payment(recipient, 123, note, params()))
	note[0] ^= 1
	req := must[[]byte](t)(w.Encode(tx))
	sign := func(key *mldsa.PrivateKey) wallet.Approval {
		var local wallet.Config
		if err := json.Unmarshal(saved, &local); err != nil {
			t.Fatal(err)
		}
		airgap := must[*wallet.Wallet](t)(wallet.New(local))
		reviewed := must[types.Transaction](t)(airgap.Decode(req))
		if reviewed.Receiver != recipient || reviewed.Amount != 123 || string(reviewed.Note) != "invoice 8" || airgap.Address() != w.Address() {
			t.Fatal("changed payment")
		}
		approval := must[wallet.Approval](t)(airgap.Sign(reviewed, key))
		encoded := must[[]byte](t)(json.Marshal(approval))
		var received wallet.Approval
		if err := json.Unmarshal(encoded, &received); err != nil {
			t.Fatal(err)
		}
		if err := w.Verify(tx, received); err != nil {
			t.Fatal(err)
		}
		return received
	}
	one, three := sign(a), sign(c)
	if one.Index != 0 || three.Index != 2 {
		t.Fatal("owner indices")
	}
	raw := must[[]byte](t)(w.Assemble(tx, three, one))
	if !bytes.Equal(raw, must[[]byte](t)(w.Assemble(tx, one, three))) {
		t.Fatal("input order affected signed bytes")
	}
	var st types.SignedTxn
	if err := msgpack.Decode(raw, &st); err != nil {
		t.Fatal(err)
	}
	args := st.Lsig.Args
	if len(args) != 6 || len(args[4])+len(args[5]) != 0 || args[0][0] != 0 || args[2][0] != 2 || !bytes.Equal(args[0][1:], a.PublicKey().Bytes()) || !bytes.Equal(args[2][1:], c.PublicKey().Bytes()) {
		t.Fatal("wrong quorum layout")
	}
	if err := mldsa.Verify(c.PublicKey(), algo.TransactionID(st.Txn), args[3], &mldsa.Options{Context: "CryptoLab/pay/v1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Sign(tx, secret(t, 4)); err == nil {
		t.Fatal("unregistered signer")
	}
	wrong := three
	wrong.Index = 1
	for _, approvals := range [][]wallet.Approval{nil, {one}, {one, one}, {one, wrong}, {one, three, sign(b)}} {
		if _, err := w.Assemble(tx, approvals...); err == nil {
			t.Fatal("invalid quorum accepted")
		}
	}
}

func TestPay44Address(t *testing.T) {
	k := must[*mldsa.PrivateKey](t)(mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{1}, mldsa.PrivateKeySize)))
	w := must[*wallet.Wallet](t)(wallet.New(wallet.Config{Mode: wallet.Pay44, GenesisHash: genesis, Owners: [][]byte{k.PublicKey().Bytes()}}))
	if got := w.Address().String(); got != "IP3TCCX5G5XX7R4F35FHEZV2OVEUSPSTG7EXD3BWPHANRNXHO7MTRBIAAI" {
		t.Fatalf("pay44 template address changed: %s", got)
	}
}

func TestHybrid(t *testing.T) {
	k := secret(t, 1)
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	cfg := wallet.Config{Mode: wallet.Hybrid, GenesisHash: genesis, Owners: [][]byte{k.PublicKey().Bytes()}, Ed25519: ed.Public().(ed25519.PublicKey)}
	w := must[*wallet.Wallet](t)(wallet.New(cfg))
	if got := w.Address().String(); got != "CINE2DFMDMQ3KRLDWWQIEKT2YB62N2BI7SG2TFF7O3DF6WORA6RAOTBMSI" {
		t.Fatalf("hybrid template address changed: %s", got)
	}
	cfg.Ed25519[0] ^= 1
	tx := must[types.Transaction](t)(w.Payment(recipient, 1, nil, params()))
	ml := must[wallet.Approval](t)(w.Sign(tx, k))
	classical := must[wallet.Approval](t)(w.Sign(tx, ed))
	if !ed25519.Verify(ed.Public().(ed25519.PublicKey), append([]byte("CryptoLab/pay/v1"), algo.TransactionID(tx)...), classical.Signature) {
		t.Fatal("wrong Ed25519 payload")
	}
	must[[]byte](t)(w.Assemble(tx, classical, ml))
	if _, err := w.Sign(tx, ed25519.PrivateKey{}); err == nil {
		t.Fatal("short key")
	}
	if _, err := w.Sign(tx, ed25519.NewKeyFromSeed(make([]byte, 32))); err == nil {
		t.Fatal("wrong key")
	}
	bad := classical
	bad.Signature = ed25519.Sign(ed, algo.TransactionID(tx))
	for _, approvals := range [][]wallet.Approval{{ml}, {classical}, {ml, ml}, {classical, classical}, {ml, bad}} {
		if _, err := w.Assemble(tx, approvals...); err == nil {
			t.Fatal("invalid hybrid")
		}
	}
}

func TestPolicy(t *testing.T) {
	x := secret(t, 1).PublicKey().Bytes()
	network := genesis
	for _, cfg := range []wallet.Config{
		{Mode: wallet.Pay65, Owners: [][]byte{x}},
		{GenesisHash: network, Mode: "unknown", Owners: [][]byte{x}},
		{GenesisHash: network, Mode: wallet.Pay44, Owners: [][]byte{x}},
		{GenesisHash: network, Mode: wallet.Pay65, Owners: [][]byte{x, x}},
		{GenesisHash: network, Mode: wallet.Pay65, Owners: [][]byte{x}, Threshold: 1},
		{GenesisHash: network, Mode: wallet.Pay65, Owners: [][]byte{x}, Ed25519: []byte{9}},
		{GenesisHash: network, Mode: wallet.Pay65, Owners: [][]byte{make([]byte, len(x))}},
		{GenesisHash: network, Mode: wallet.Hybrid, Owners: [][]byte{x}},
		{GenesisHash: network, Mode: wallet.Hybrid, Owners: [][]byte{x}, Ed25519: append([]byte{1}, make([]byte, 31)...)},
		{GenesisHash: network, Mode: wallet.Quorum, Owners: [][]byte{x, x}, Threshold: 2},
		{GenesisHash: network, Mode: wallet.Quorum, Owners: [][]byte{x}, Threshold: 2},
		{GenesisHash: network, Mode: wallet.Quorum, Owners: [][]byte{x}, Threshold: 0},
		{GenesisHash: network, Mode: wallet.Quorum, Owners: make([][]byte, 129), Threshold: 1},
		{GenesisHash: network, Mode: wallet.Quorum, Owners: make([][]byte, 4), Threshold: 4},
	} {
		if _, err := wallet.New(cfg); err == nil {
			t.Errorf("accepted invalid %s", cfg.Mode)
		}
	}
}

func TestRequest(t *testing.T) {
	w, k := single(t)
	if got := w.Address().String(); got != "THLQXPIELBA4JKGRYZLOI7OGYRZ4WG7MLWGNKWPB6APH45O4RF4KQ2EG4Y" {
		t.Fatalf("pay65 template address changed: %s", got)
	}
	tx := must[types.Transaction](t)(w.Payment(recipient, 123, nil, params()))
	ok := must[wallet.Approval](t)(w.Sign(tx, k))
	for name, change := range map[string]func(*types.Transaction){
		"sender":    func(x *types.Transaction) { x.Sender[0] ^= 1 },
		"network":   func(x *types.Transaction) { x.GenesisHash[0] ^= 1 },
		"receiver":  func(x *types.Transaction) { x.Receiver = types.Address{} },
		"type":      func(x *types.Transaction) { x.Type = types.AssetTransferTx },
		"extra":     func(x *types.Transaction) { x.AssetAmount = 1 },
		"rekey":     func(x *types.Transaction) { x.RekeyTo = recipient },
		"close":     func(x *types.Transaction) { x.CloseRemainderTo = recipient },
		"group":     func(x *types.Transaction) { x.Group[0] = 1 },
		"order":     func(x *types.Transaction) { x.LastValid = 0 },
		"window":    func(x *types.Transaction) { x.LastValid++ },
		"note":      func(x *types.Transaction) { x.Note = make([]byte, 1025) },
		"genesisID": func(x *types.Transaction) { x.GenesisID = strings.Repeat("x", 129) },
		"low fee":   func(x *types.Transaction) { x.Fee-- },
		"high fee":  func(x *types.Transaction) { x.Fee = 10001 },
	} {
		bad := tx
		change(&bad)
		if _, err := w.Decode(msgpack.Encode(bad)); err == nil {
			t.Errorf("decoded %s", name)
		}
		if _, err := w.Sign(bad, k); err == nil {
			t.Errorf("signed %s", name)
		}
		if _, err := w.Assemble(bad, ok); err == nil {
			t.Errorf("assembled %s", name)
		}
	}
	req := must[[]byte](t)(w.Encode(tx))
	for _, raw := range [][]byte{nil, req[:len(req)-1], append(bytes.Clone(req), req...), make([]byte, 4097), must[[]byte](t)(w.Assemble(tx, ok))} {
		if _, err := w.Decode(raw); err == nil {
			t.Fatal("invalid request accepted")
		}
	}
	changed := tx
	changed.Amount++
	if err := w.Verify(changed, ok); err == nil {
		t.Fatal("wrong TxID")
	}
	relabeled := ok
	relabeled.TxID = algo.GetTxID(changed)
	if _, err := w.Assemble(changed, relabeled); err == nil {
		t.Fatal("changed amount")
	}
	for _, i := range []int{-1, 1, 128} {
		bad := ok
		bad.Index = i
		if err := w.Verify(tx, bad); err == nil {
			t.Fatal("invalid index", i)
		}
	}
	ok.Signature[0] ^= 1
	if _, err := w.Assemble(tx, ok); err == nil {
		t.Fatal("invalid signature")
	}
}

func TestFees(t *testing.T) {
	w, k := single(t)
	sp := params()
	sp.Fee = 1
	tx := must[types.Transaction](t)(w.Payment(recipient, 123, nil, sp))
	raw := must[[]byte](t)(w.Assemble(tx, must[wallet.Approval](t)(w.Sign(tx, k))))
	if int(tx.Fee) != len(raw) {
		t.Fatal(tx.Fee, len(raw))
	}
	sp.Fee = ^types.MicroAlgos(0)
	if _, err := w.Payment(recipient, 123, nil, sp); err == nil {
		t.Fatal("overflowing per-byte fee")
	}
	sp.FlatFee = true
	sp.Fee = 10000
	if must[types.Transaction](t)(w.Payment(recipient, 123, nil, sp)).Fee != 10000 {
		t.Fatal("changed flat fee")
	}
	sp.GenesisHash = append(sp.GenesisHash, 0)
	if _, err := w.Payment(recipient, 123, nil, sp); err == nil {
		t.Fatal("truncated genesis hash")
	}
}
