package ledger_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"testing"

	"github.com/AlgoNode/tealgo-cryptolab"
	"github.com/AlgoNode/tealgo/tealtest"
)

func TestCryptoLabPrimitives(t *testing.T) {
	n := tealtest.Start(t)
	sender := n.Account(t, 200_000_000)
	create := func(t *testing.T, name string, args ...any) labApp {
		t.Helper()
		c := tealtest.Build(t, labDir+name+".go", nil)
		t.Logf("%s approval %d bytes", name, len(c.Files["approval.bin"]))
		return labApp{must[*tealtest.App](t)(n.Create(c, sender, "create", args...)), t, sender}
	}
	t.Run("erasure", func(t *testing.T) {
		a := create(t, "erasure")
		for _, words := range [][4]uint32{{1, 8, 27, 64}, {2147483646, 0, 2147483645, 2}, {0, 2147483646, 0, 2147483646}} {
			data := make([]byte, 0, 16)
			for _, v := range words {
				data = binary.BigEndian.AppendUint32(data, v)
			}
			code, ok := cryptolab.EncodeRS31(data)
			if !ok || !bytes.Equal(labBytes(t, a.call(1000, "encode", data)), code) {
				t.Fatal("parity")
			}
			var points []byte
			for _, i := range []uint32{8, 5, 7, 6} {
				points = binary.BigEndian.AppendUint32(points, i)
				points = append(points, code[4*i-4:4*i]...)
			}
			if a.call(2000, "recoverSymbol", points, uint64(3)) != uint64(words[2]) {
				t.Fatal("recovery")
			}
			copy(points[8:], points[:8])
			a.reject(2000, "recoverSymbol", points, uint64(3))
		}
		a.reject(1000, "encode", bytes.Repeat([]byte{255}, 16))
		a.reject(2000, "recoverSymbol", make([]byte, 32), uint64(2))
	})
	t.Run("checkpoint", func(t *testing.T) {
		link := [32]byte{9}
		next, _ := cryptolab.Advance(link, 16)
		anchor, _ := cryptolab.Advance(next, 1)
		a := create(t, "checkpoint", anchor)
		other := a
		other.sender = n.Account(t, 5_000_000)
		other.reject(1000, "advance", uint64(1), next)
		a.reject(1000, "advance", uint64(17), link)
		a.call(1000, "advance", uint64(1), next)
		a.reject(1000, "advance", uint64(1), next)
		a.reject(1000, "advance", uint64(16), link)
		a.call(1000, "advance", uint64(17), link)
		if a.Global(t, "last") != uint64(17) || !bytes.Equal(a.Global(t, "anchor").([]byte), link[:]) {
			t.Fatal("checkpoint")
		}
	})
	t.Run("sample", func(t *testing.T) {
		a := create(t, "sample")
		var d [32]byte
		for _, bound := range []uint64{1, 10, 1<<63 + 1, math.MaxUint64} {
			for _, lane := range []uint64{0, math.MaxUint64} {
				binary.BigEndian.PutUint64(d[24:], lane)
				want, _ := cryptolab.Sample(d, bound)
				if a.call(1000, "uniform", d, bound) != want {
					t.Fatal("uniform")
				}
			}
		}
		a.reject(1000, "uniform", d, uint64(0))
		for _, count := range []int{3, 8, 9, 16} {
			weights := make([]uint64, count)
			weights[0], weights[count-1] = 2, 8
			table, _ := cryptolab.Cumulative(weights)
			fee := uint64(1000)
			for _, lane := range []uint64{0, 16, 20} {
				binary.BigEndian.PutUint64(d[24:], lane)
				want, _ := cryptolab.SampleWeighted(d, weights)
				if a.call(fee, "weighted", d, table) != want {
					t.Fatal("weighted")
				}
			}
			table[15] = 1
			a.reject(fee, "weighted", d, table)
		}
		for _, size := range []int{0, 7, 8, 136} {
			a.reject(2000, "weighted", d, make([]byte, size))
		}
	})
	t.Run("opening", func(t *testing.T) {
		ctx, salt := [32]byte{1}, [32]byte{2}
		for _, v := range [][]byte{{}, bytes.Repeat([]byte{42}, 1024)} {
			h, _ := cryptolab.Commit(ctx, salt, v)
			a := create(t, "opening", ctx, h)
			a.reject(1000, "reveal", [32]byte{}, v)
			other := a
			other.sender = n.Account(t, 5_000_000)
			other.reject(1000, "reveal", salt, v)
			a.reject(1000, "reveal", salt, append(bytes.Clone(v), 0))
			a.call(1000, "reveal", salt, v)
			a.reject(1000, "reveal", salt, v)
		}
	})
	t.Run("auditlog", func(t *testing.T) {
		var l cryptolab.Log
		appendTo := func(size uint64) {
			for l.Size() < size {
				if err := l.Append(binary.BigEndian.AppendUint64(nil, l.Size())); err != nil {
					t.Fatal(err)
				}
			}
		}
		appendTo(1)
		root := must[[32]byte](t)(l.Root())
		a := create(t, "auditlog", l.Size(), root)
		if a.call(1000, "includes", uint64(0), make([]byte, 8), []byte{}) != true {
			t.Fatal("singleton")
		}
		for _, size := range []uint64{2, 3, 7, 8, 13, 16, 17, 31, 32, 63, 64, 65, 127, 128, 256, 257, 16383, 16384, 16385} {
			old := l.Size()
			appendTo(size)
			root = must[[32]byte](t)(l.Root())
			proof := must[[]byte](t)(l.Consistency(old))
			fee := uint64(1000)
			if size > 64 {
				fee = 2000
				if size > 16384 {
					fee = 3000
				}
			}
			a.reject(fee, "extend", size, [32]byte{}, proof)
			if size == 13 {
				other := a
				other.sender = n.Account(t, 5_000_000)
				other.reject(fee, "extend", size, root, proof)
				bad := bytes.Clone(proof)
				bad[0] ^= 1
				a.reject(fee, "extend", size, root, bad)
			}
			a.reject(fee, "extend", size, root, append(bytes.Clone(proof), make([]byte, 32)...))
			a.reject(fee, "extend", size, root, proof[:len(proof)-32])
			a.call(fee, "extend", size, root, proof)
			fee = 1000
			if size > 256 {
				fee = 2000
			}
			for _, i := range []uint64{0, size - 1} {
				path := must[[]byte](t)(l.Inclusion(i))
				if a.call(fee, "includes", i, binary.BigEndian.AppendUint64(nil, i), path) != true || a.call(fee, "includes", i, binary.BigEndian.AppendUint64(nil, i^1), path) != false {
					t.Fatal("inclusion")
				}
				a.reject(fee, "includes", i, binary.BigEndian.AppendUint64(nil, i), path[:len(path)-32])
			}
		}
	})
	t.Run("full", func(t *testing.T) {
		// A perfect tree of identical leaves needs only one hash per level.
		entry := make([]byte, 1024)
		level := sha256.Sum256(append([]byte{0}, entry...))
		old := level
		var path []byte
		node := func(l, r [32]byte) [32]byte { return sha256.Sum256(append(append([]byte{1}, l[:]...), r[:]...)) }
		for i := range 20 {
			path = append(path, level[:]...)
			if i > 0 {
				old = node(level, old)
			}
			level = node(level, level)
		}
		const size = uint64(cryptolab.MaxLogSize)
		proof := append(bytes.Clone(path[:32]), path...)
		if !cryptolab.VerifyConsistency(old, level, size-1, size, proof) {
			t.Fatal("consistency vector")
		}
		a := create(t, "auditlog", size-1, old)
		a.call(3000, "extend", size, level, proof)
		for _, i := range []uint64{0, size - 1} {
			if !cryptolab.VerifyInclusion(level, size, i, entry, path) || a.call(2000, "includes", i, entry, path) != true {
				t.Fatal("full path")
			}
		}
	})
}
