package ledger_test

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/AlgoNode/tealgo-cryptolab"
	"github.com/AlgoNode/tealgo/tealtest"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

const labDir = "../examples/testdata/"

func labBytes(t *testing.T, v any) []byte {
	t.Helper()
	if b, ok := v.([]byte); ok {
		return b
	}
	var b []byte
	for _, x := range v.([]any) {
		b = append(b, x.(byte))
	}
	return b
}

type labApp struct {
	*tealtest.App
	t      *testing.T
	sender crypto.Account
}

func (a labApp) params(fee uint64, method string, args ...any) transaction.AddMethodCallParams {
	a.t.Helper()
	p := must[transaction.AddMethodCallParams](a.t)(a.Params(a.sender, method, args...))
	p.SuggestedParams.Fee = types.MicroAlgos(fee)
	p.SuggestedParams.LastRoundValid = p.SuggestedParams.FirstRoundValid + 100
	if method == "join" {
		p.OnComplete = types.OptInOC
	}
	return p
}

// Measure a signed call without simulation overrides, then submit it.
func (a labApp) call(fee uint64, method string, args ...any) any {
	a.t.Helper()
	p := a.params(fee, method, args...)
	var g transaction.AtomicTransactionComposer
	if err := tealtest.Add(&g, p); err != nil {
		a.t.Fatal(err)
	}
	r := must[transaction.SimulateResult](a.t)(g.Simulate(context.Background(), a.Node.Algod, models.SimulateRequest{})).SimulateResponse.TxnGroups[0]
	if r.FailureMessage != "" || r.AppBudgetConsumed > r.AppBudgetAdded || r.AppBudgetConsumed == 0 || fee == 1000 && r.AppBudgetAdded != 700 {
		a.t.Fatalf("%s %d/%d %.300s", method, r.AppBudgetConsumed, r.AppBudgetAdded, r.FailureMessage)
	}
	a.t.Logf("%s %d/%d fee=%d", method, r.AppBudgetConsumed, r.AppBudgetAdded, fee)
	return must[transaction.ABIMethodResult](a.t)(a.Send(p)).ReturnValue
}

func (a labApp) reject(fee uint64, method string, args ...any) {
	a.t.Helper()
	var f *tealtest.Failure
	if _, err := a.Send(a.params(fee, method, args...)); !errors.As(err, &f) {
		a.t.Fatalf("expected rejection from %s, got %v", method, err)
	}
}

func TestCryptoLab(t *testing.T) {
	n := tealtest.Start(t)
	sender := n.Account(t, 200_000_000)
	create := func(t *testing.T, name string, args ...any) labApp {
		t.Helper()
		return labApp{must[*tealtest.App](t)(n.Create(tealtest.Build(t, labDir+name+".go", nil), sender, "create", args...)), t, sender}
	}
	t.Run("member", func(t *testing.T) {
		value := [32]byte{7}
		for _, depth := range []int{8, 12, 16, 20} {
			path := make([]byte, depth*32)
			node := sha256.Sum256(append([]byte{0, 0, 0, 4}, value[:]...))
			rightmost := node
			for i := range depth {
				s := sha256.Sum256([]byte{byte(i)})
				copy(path[32*i:], s[:])
				rightmost = sha256.Sum256(append(append([]byte{0, 0, 0, 5}, s[:]...), rightmost[:]...))
				node = sha256.Sum256(append(append([]byte{0, 0, 0, 5}, node[:]...), s[:]...))
			}
			a := create(t, "member", node, depth)
			if a.call(1000, "check", 0, value, path) != true || a.call(1000, "check", 1, value, path) != false {
				t.Fatal("direction")
			}
			a.reject(1000, "check", 1<<depth, value, path)
			a.reject(1000, "check", 0, value, path[:len(path)-32])
			last := create(t, "member", rightmost, depth)
			if last.call(1000, "check", 1<<depth-1, value, path) != true {
				t.Fatal("rightmost leaf", depth)
			}
		}
	})
	t.Run("table", func(t *testing.T) {
		seed := must[[]byte](t)(hex.DecodeString("2602205dd29b3789ffa1e59410f6fdf3eb39b5c31fb63abc199b33d06af5824a"))
		table := cryptolab.NewTable([32]byte(seed))
		pk := table.PublicKey()
		a := create(t, "table", pk)
		for _, i := range []uint64{337357, 385375, 0, 1048575} {
			var msg []byte
			if i != 337357 {
				msg = []byte("fixture")
			}
			if i == 385375 {
				msg = must[[]byte](t)(hex.DecodeString("c15c0289ec2d0a9167ec8e65a18debbe5e5532fbeea293f80bc942ee9086c171b9b501d1d854bb7180021590ff0b4dc3a5"))
			}
			proof, _ := table.Open(i)
			out, ok := cryptolab.Verify20(pk, i, msg, proof[:])
			if !ok || !bytes.Equal(labBytes(t, a.call(1000, "verify", i, msg, proof)), out[:]) {
				t.Fatal(i)
			}
			a.reject(1000, "verify", i^1, msg, proof)
			a.reject(1000, "verify", i+1<<20, msg, proof)
			if i == 1048575 {
				bigMessage := make([]byte, 4012)
				expected, ok := cryptolab.Verify20(pk, i, bigMessage, proof[:])
				if !ok || !bytes.Equal(labBytes(t, a.call(2000, "verify", i, bigMessage, proof)), expected[:]) {
					t.Fatal("long message")
				}
				a.reject(2000, "verify", i, append(bigMessage, 0), proof)
			}
			proof[0] ^= 1
			a.reject(1000, "verify", i, msg, proof)
			proof[0] ^= 1
			proof[655] ^= 1
			a.reject(1000, "verify", i, msg, proof)
		}
	})
	t.Run("set", func(t *testing.T) {
		v := make([]uint64, 256)
		for i := range v {
			v[i] = uint64(2*i + 1)
		}
		tree := must[*cryptolab.Tree](t)(cryptolab.NewSet(v))
		a := create(t, "set", tree.Root())
		left, _ := tree.Path(0)
		right, _ := tree.Path(1)
		last, _ := tree.Path(255)
		other, _ := tree.Path(2)
		if a.call(1000, "contains", 1, 3, right) != true || a.call(1000, "contains", 1, 4, right) != false {
			t.Fatal("membership")
		}
		for _, row := range []struct {
			i, x, l, r uint64
			u, v       []byte
			want       bool
		}{
			{0, 2, 1, 3, left, right, true}, {0, 0, 0, 1, nil, left, true}, {255, 512, 511, 0, last, nil, true},
			{0, 3, 1, 3, left, right, false}, {0, 3, 1, 5, left, other, false}, {0, 2, 1, 0, left, nil, false},
		} {
			if cryptolab.VerifyAbsent(tree.Root(), 8, row.i, row.x, row.l, row.r, row.u, row.v) != row.want {
				t.Fatal("reference absence", row.x)
			}
			if a.call(1000, "absent", row.i, row.x, row.l, row.r, row.u, row.v) != row.want {
				t.Fatal(row.x)
			}
		}
	})
	t.Run("gap", func(t *testing.T) {
		for _, depth := range []uint64{8, 12, 16, 20} {
			values := make([]uint64, 1<<depth)
			for i := range values {
				values[i] = uint64(i) * 2
			}
			tree := must[*cryptolab.Tree](t)(cryptolab.NewSet(values))
			a := create(t, "gap", tree.Root(), depth)
			fee := func(i uint64) uint64 {
				if depth > 12 || depth == 12 && i%2 != 0 {
					return 2000
				}
				return 1000
			}
			for _, i := range []uint64{0, 1, 1<<(depth-1) - 1, 1<<depth - 2} {
				path, ok := tree.GapPath(i)
				if !ok || !cryptolab.VerifyGap(tree.Root(), depth, i, i*2+1, i*2, i*2+2, path) {
					t.Fatal("reference", depth, i)
				}
				t.Logf("depth=%d index=%d path=%d", depth, i, len(path))
				if a.call(fee(i), "gap", i, i*2+1, i*2, i*2+2, path) != true {
					t.Fatal("gap", depth, i)
				}
				if depth == 8 {
					if a.call(fee(i), "gap", i, i*2, i*2, i*2+2, path) != false {
						t.Fatal("not strict")
					}
					a.reject(fee(i), "gap", i, i*2+1, i*2, i*2+2, path[32:])
					path[0] ^= 1
					if a.call(fee(i), "gap", i, i*2+1, i*2, i*2+2, path) != false {
						t.Fatal("changed path")
					}
				}
			}
			a.reject(fee(1), "gap", 1<<depth-1, 1, 0, 2, []byte{})
		}
	})
	t.Run("draws", func(t *testing.T) {
		ctx := context.Background()
		bob := n.Account(t, 100_000_000)
		params := func() types.SuggestedParams { return must[types.SuggestedParams](t)(n.Algod.SuggestedParams().Do(ctx)) }
		sp := params()
		first := uint64(sp.FirstRoundValid) + 24
		a := create(t, "draws", first, 32, 1, 3)
		b := a
		b.sender = bob
		ca, cb := cryptolab.NewChains([32]byte{1}), cryptolab.NewChains([32]byte{2})
		a.call(1000, "join", ca.Root())
		b.call(1000, "join", cb.Root())
		x, path, _ := ca.Open(8)
		a.reject(1000, "reveal", 8, x, path)
		for r := uint64(params().FirstRoundValid); r < first+32; r++ {
			n.Pay(t, bob.Address, 1)
		}
		b.reject(1000, "reveal", 8, x, path)
		path[0] ^= 1
		a.reject(1000, "reveal", 8, x, path)
		if a.Local(t, sender.Address, "lot.last") != uint64(0) {
			t.Fatal("failed proof consumed the slot")
		}
		for _, d := range []struct {
			a    labApp
			c    *cryptolab.Chains
			slot uint64
		}{{a, ca, 8}, {b, cb, 8}, {a, ca, 32}} {
			x, path, _ := d.c.Open(d.slot)
			r := first + d.slot - 1
			block := must[types.Block](t)(n.Algod.Block(r).Do(ctx))
			draw := cryptolab.Draw{GenesisHash: [32]byte(sp.GenesisHash), AppID: a.ID, Player: d.a.sender.Address, Head: d.c.Root(), Slot: d.slot, Round: r, Seed: block.Seed}
			if d.a.call(1000, "reveal", d.slot, x, path) != cryptolab.Wins(draw.Score(x), 1, 3) {
				t.Fatal(d.slot)
			}
			d.a.reject(1000, "reveal", d.slot, x, path)
			if d.a.Local(t, d.a.sender.Address, "lot.last") != d.slot {
				t.Fatal("checkpoint", d.slot)
			}
		}
	})
	t.Run("algebra", func(t *testing.T) {
		a := create(t, "algebra")
		const p uint64 = 2147483647
		mod := big.NewInt(2147483647)
		x, y := big.NewInt(2147483646), big.NewInt(37)
		residue := func(n *big.Int) any { return n.Mod(n, mod).Uint64() }
		want := []any{residue(new(big.Int).Add(x, y)), residue(new(big.Int).Sub(x, y)), residue(new(big.Int).Mul(x, y)), residue(new(big.Int).Mul(x, new(big.Int).ModInverse(y, mod)))}
		if got := a.call(1000, "arithmetic", p-1, 37); !reflect.DeepEqual(got, want) {
			t.Fatal(got, want)
		}
		a.reject(1000, "arithmetic", 1, 0)
		a.reject(1000, "arithmetic", p, 1)
		if a.call(2000, "power", 0, 0) != uint64(1) {
			t.Fatal("empty product")
		}
		if a.call(2000, "power", 37, ^uint64(0)) != new(big.Int).Exp(y, new(big.Int).SetUint64(^uint64(0)), mod).Uint64() {
			t.Fatal("power")
		}
		var coeff, points []byte
		for i := range 16 {
			coeff = binary.BigEndian.AppendUint32(coeff, uint32(i+1))
		}
		if a.call(1000, "eval", coeff, p-1) != uint64(8) {
			t.Fatal("Horner")
		}
		for i := uint32(1); i <= 4; i++ {
			points = binary.BigEndian.AppendUint32(points, i)
			points = binary.BigEndian.AppendUint32(points, 2*i*i*i+7)
		}
		if a.call(2000, "interpolate", points, 5) != uint64(257) || a.call(2000, "interpolate", points, 2) != uint64(23) {
			t.Fatal("Lagrange")
		}
		for i := 1; i <= 4; i++ {
			raw := points[:8*i]
			want, ok := cryptolab.Interpolate31(raw, p-2)
			if !ok || a.call(2000, "interpolate", raw, p-2) != want {
				t.Fatal("interpolation", i)
			}
		}
		if want, ok := cryptolab.Eval31(coeff, p-2); !ok || a.call(1000, "eval", coeff, p-2) != want {
			t.Fatal("evaluation")
		}
		a.reject(2000, "interpolate", append(bytes.Clone(points), make([]byte, 8)...), 5)
		a.reject(2000, "interpolate", points[:9], 5)
		a.reject(2000, "interpolate", make([]byte, 16), 5)
		a.reject(1000, "eval", coeff[:3], 0)
		a.reject(1000, "eval", []byte{127, 255, 255, 255}, 1)
	})
	t.Run("derive", func(t *testing.T) {
		a := create(t, "derive")
		for _, key := range [][]byte{bytes.Repeat([]byte{11}, 20), bytes.Repeat([]byte{170}, 131)} {
			h := hmac.New(sha256.New, key)
			h.Write([]byte("Hi There"))
			if !bytes.Equal(labBytes(t, a.call(1000, "mac", key, []byte("Hi There"))), h.Sum(nil)) {
				t.Fatal("HMAC")
			}
		}
		for _, size := range []int{1, 42, 64, 128} {
			salt := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
			info := []byte{240, 241, 242, 243, 244, 245, 246, 247, 248, 249}
			ikm := bytes.Repeat([]byte{11}, 22)
			if size == 1 {
				salt = nil
				info = nil
			}
			want := must[[]byte](t)(hkdf.Key(sha256.New, ikm, salt, string(info), size))
			if !bytes.Equal(labBytes(t, a.call(1000, "derive", salt, ikm, info, size)), want) {
				t.Fatal(size)
			}
		}
		// Exercise the AVM's 4096-byte concatenation boundary.
		ikm, info := make([]byte, 4032), make([]byte, 3999)
		want := must[[]byte](t)(hkdf.Key(sha256.New, ikm, nil, string(info), 128))
		if !bytes.Equal(labBytes(t, a.call(3000, "derive", []byte{}, ikm, info, 128)), want) {
			t.Fatal("maximum HKDF inputs")
		}
		for _, size := range []int{32, 3999} {
			salt := make([]byte, 4032)
			info := make([]byte, size)
			fee := uint64(2000)
			if size > 32 {
				fee = 4000
			}
			want := must[[]byte](t)(hkdf.Key(sha256.New, ikm, salt, string(info), 128))
			if !bytes.Equal(labBytes(t, a.call(fee, "derive", salt, ikm, info, 128)), want) {
				t.Fatal("HKDF budget", size)
			}
		}
		a.reject(3000, "derive", []byte{}, ikm, append(info, 0), 128)
		a.reject(2000, "mac", []byte{}, append(ikm, 0))
		a.reject(1000, "derive", []byte{}, []byte{}, []byte{}, 0)
		a.reject(1000, "derive", []byte{}, []byte{}, []byte{}, 129)
	})
	t.Run("lms", func(t *testing.T) {
		// RFC 8554 A.2 top-level public key, subordinate public key and its signature.
		parts := strings.Fields(string(must[[]byte](t)(os.ReadFile("testdata/lms.txt"))))
		decode := func(i int) []byte { return must[[]byte](t)(hex.DecodeString(parts[i])) }
		pk, msg, sig := decode(0), decode(1), decode(2)
		if !cryptolab.VerifyLMS(pk, msg, sig) {
			t.Fatal("reference LMS")
		}
		a := create(t, "lms", pk)
		if a.call(29000, "verify", msg, sig) != true {
			t.Fatal("RFC 8554")
		}
		sig[2507] ^= 1
		if cryptolab.VerifyLMS(pk, msg, sig) || a.call(29000, "verify", msg, sig) != false {
			t.Fatal("path")
		}
		sig[2507] ^= 1
		msg[0] ^= 1
		if cryptolab.VerifyLMS(pk, msg, sig) || a.call(29000, "verify", msg, sig) != false {
			t.Fatal("message")
		}
		msg[0] ^= 1
		for _, i := range []int{8, 40, 2183} {
			sig[i] ^= 1
			if cryptolab.VerifyLMS(pk, msg, sig) || a.call(43000, "verify", msg, sig) != false {
				t.Fatal("changed LM-OTS", i)
			}
			sig[i] ^= 1
		}
		for _, i := range []int{0, 7, 2187} {
			sig[i] ^= 1
			if cryptolab.VerifyLMS(pk, msg, sig) {
				t.Fatal("accepted malformed signature", i)
			}
			a.reject(29000, "verify", msg, sig)
			sig[i] ^= 1
		}
	})
}
