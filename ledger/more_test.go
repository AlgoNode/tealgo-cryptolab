//go:build go1.27

// More checks of all packages, which the coding agent that wrote parts of them made
// in a second reading. They are no audit.
package ledger_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"math/bits"
	"testing"

	cl "github.com/AlgoNode/tealgo-cryptolab"
	"github.com/AlgoNode/tealgo/tealtest"
)

// These two checks describe desired post-review behavior. Keep the fixture
// independent of application code until the relevant policy has been settled.
func TestReviewEnrollment(t *testing.T) {
	ml := must[*mldsa.PrivateKey](t)(mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32)))
	ed := ed25519.NewKeyFromSeed(make([]byte, 32))
	if _, err := cl.HybridPair(ml.PublicKey(), ed.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	// Public enrollment fixture from wallet.TestPolicy. No signing involved.
	invalid := append([]byte{1}, make([]byte, 31)...)
	if _, err := cl.HybridPair(ml.PublicKey(), invalid); err == nil {
		t.Error("accepted a public key rejected by wallet.TestPolicy")
	}
}

func TestReviewLogCopy(t *testing.T) {
	var l cl.Log
	for i := range 16 {
		if err := l.Append([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		a, b := l, l
		if err := a.Append([]byte("next")); err != nil {
			t.Fatal(err)
		}
		before := must[[32]byte](t)(a.Root())
		if err := b.Append([]byte("other")); err != nil {
			t.Fatal(err)
		}
		if must[[32]byte](t)(a.Root()) != before {
			t.Fatalf("append to b changed a.Root at prefix length %d", l.Size())
		}
	}
}

func TestReviewLedger(t *testing.T) {
	node := tealtest.Start(t)
	sender := node.Account(t, 100_000_000)
	app := func(t *testing.T, name string, args ...any) labApp {
		t.Helper()
		c := tealtest.Build(t, labDir+name+".go", nil)
		return labApp{must[*tealtest.App](t)(node.Create(c, sender, "create", args...)), t, sender}
	}
	t.Run("erasure", func(t *testing.T) {
		a := app(t, "erasure")
		// f(x) = -5x^3 + 23x^2 - 7x - 11. No interpolation in the oracle.
		f := func(x int64) uint64 { return uint64((2147483647 - 5*x*x*x + 23*x*x - 7*x - 11) % 2147483647) }
		var code []byte
		for x := int64(1); x <= 8; x++ {
			code = binary.BigEndian.AppendUint32(code, uint32(f(x)))
		}
		if !bytes.Equal(labBytes(t, a.call(1000, "encode", code[:16])), code) {
			t.Fatal("parity")
		}
		for mask := 0; mask < 256; mask++ {
			if bits.OnesCount(uint(mask)) != 4 {
				continue
			}
			var points []byte
			var missing uint64
			for i := 8; i > 0; i-- {
				if mask&(1<<(i-1)) == 0 {
					missing = uint64(i)
					continue
				}
				points = binary.BigEndian.AppendUint32(points, uint32(i))
				points = append(points, code[4*i-4:4*i]...)
			}
			if a.call(2000, "recoverSymbol", points, missing) != f(int64(missing)) {
				t.Fatalf("subset %08b", mask)
			}
		}
	})
	t.Run("sampling", func(t *testing.T) {
		a := app(t, "sample")
		total := new(big.Int).Lsh(big.NewInt(1), 64)
		for _, b := range []uint64{3, 17, 1 << 32, 1<<63 + 1, ^uint64(0)} {
			r := new(big.Int).Rem(total, new(big.Int).SetUint64(b)).Uint64()
			for _, x := range []uint64{0, r - 1, r, r + 1, ^uint64(0)} {
				var d [32]byte
				for i := range 4 {
					binary.BigEndian.PutUint64(d[8*i:], x)
				}
				want := b
				if x >= r {
					want = x % b
				}
				if a.call(1000, "uniform", d, b) != want {
					t.Fatal(b, x, want)
				}
			}
		}
	})
	t.Run("hkdf", func(t *testing.T) {
		a := app(t, "derive")
		salt, ikm := bytes.Repeat([]byte{9}, 65), []byte("ikm")
		for _, n := range []int{2030, 2031, 2032} {
			info := bytes.Repeat([]byte{7}, n)
			want := must[[]byte](t)(hkdf.Key(sha256.New, ikm, salt, string(info), 128))
			fee := uint64(2000)
			if n == 2032 {
				// The pinned profile charges for the encoded arguments as well as the inner call.
				a.reject(2000, "derive", salt, ikm, info, 128)
				fee = 2007
			}
			if !bytes.Equal(labBytes(t, a.call(fee, "derive", salt, ikm, info, 128)), want) {
				t.Fatal(n)
			}
		}
	})
	t.Run("gaps", func(t *testing.T) {
		v := make([]uint64, 4096)
		for i := range v {
			v[i] = uint64(2 * i)
		}
		tree := must[*cl.Tree](t)(cl.NewSet(v))
		a := app(t, "gap", tree.Root(), uint64(12))
		for _, i := range []uint64{2, 2046, 4094} {
			path, ok := tree.GapPath(i)
			if !ok || a.call(1000, "gap", i, 2*i+1, 2*i, 2*i+2, path) != true {
				t.Fatal(i)
			}
		}
	})
	t.Run("log", func(t *testing.T) {
		// Compare tlog's stored roots with an independent recursive RFC 6962 split.
		var tree func(start, n int) [32]byte
		tree = func(start, n int) [32]byte {
			if n == 1 {
				return sha256.Sum256([]byte{0, byte(start)})
			}
			k := 1 << (bits.Len(uint(n-1)) - 1)
			left, right := tree(start, k), tree(start+k, n-k)
			return sha256.Sum256(append(append([]byte{1}, left[:]...), right[:]...))
		}
		var l cl.Log
		var a labApp
		for size := 1; size <= 33; size++ {
			if err := l.Append([]byte{byte(size - 1)}); err != nil {
				t.Fatal(err)
			}
			root := tree(0, size)
			if must[[32]byte](t)(l.Root()) != root {
				t.Fatal(size)
			}
			if size == 1 {
				a = app(t, "auditlog", l.Size(), root)
				continue
			}
			proof := must[[]byte](t)(l.Consistency(l.Size() - 1))
			a.call(1000, "extend", l.Size(), root, proof)
			i := uint64(size / 2)
			if a.call(1000, "includes", i, []byte{byte(i)}, must[[]byte](t)(l.Inclusion(i))) != true {
				t.Fatal(size)
			}
		}
	})
}

func TestReviewSchedules(t *testing.T) {
	c := cl.NewChains([32]byte{51})
	for i := uint64(1); i <= 32768; i++ {
		x, p, ok := c.Open(i)
		if !ok || !cl.VerifyChain(c.Root(), i, x, p[:]) {
			t.Fatal(i)
		}
	}
	for _, n := range []uint64{0, 1, 2, 17, 1 << 63, ^uint64(0)} {
		for _, d := range []uint64{1, 2, 3, 17, 1 << 63, ^uint64(0)} {
			for _, s := range []uint64{0, 1, 2, 1<<63 - 1, 1 << 63, ^uint64(0)} {
				left := new(big.Int).Mul(new(big.Int).SetUint64(s), new(big.Int).SetUint64(d))
				right := new(big.Int).Lsh(new(big.Int).SetUint64(n), 64)
				if cl.Wins(s, n, d) != (n <= d && left.Cmp(right) < 0) {
					t.Fatal(s, n, d)
				}
			}
		}
	}
}
