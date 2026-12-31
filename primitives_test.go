package cryptolab

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math"
	"math/bits"
	"testing"
)

func TestRS31(t *testing.T) {
	var cubic []byte
	for i := uint32(1); i <= 8; i++ {
		cubic = binary.BigEndian.AppendUint32(cubic, i*i*i)
	}
	code, ok := EncodeRS31(cubic[:16])
	if !ok || !bytes.Equal(code, cubic) {
		t.Fatalf("cubic: %x", code)
	}
	// All 70 subsets, including subsets that contain the requested symbol.
	for mask := uint8(15); mask != 0; mask++ {
		if bits.OnesCount8(mask) != 4 {
			continue
		}
		var points []byte
		for i := range 8 {
			if mask&(1<<i) != 0 {
				points = binary.BigEndian.AppendUint32(points, uint32(i+1))
				points = append(points, code[4*i:4*i+4]...)
			}
		}
		for x := uint64(1); x <= 8; x++ {
			if y, ok := RecoverRS31(points, x); !ok || y != x*x*x {
				t.Fatalf("subset %08b, x=%d: %d", mask, x, y)
			}
		}
	}
	for _, data := range [][]byte{nil, code, bytes.Repeat([]byte{255}, 16)} {
		if _, ok := EncodeRS31(data); ok {
			t.Fatal("invalid data")
		}
	}
	valid := words(1, 1, 2, 8, 3, 27, 4, 64)
	for _, bad := range []uint32{0, 2, 9} {
		p := bytes.Clone(valid)
		binary.BigEndian.PutUint32(p, bad)
		if _, ok := RecoverRS31(p, 1); ok {
			t.Fatal("invalid index", bad)
		}
	}
	for _, x := range []uint64{0, 9} {
		if _, ok := RecoverRS31(valid, x); ok {
			t.Fatal("invalid query")
		}
	}
	binary.BigEndian.PutUint32(valid[4:], uint32(Prime31))
	if _, ok := RecoverRS31(valid, 1); ok {
		t.Fatal("noncanonical value")
	}
}

func TestChainVector(t *testing.T) {
	var chain [17][32]byte
	Fill(chain[:], [32]byte{})
	if hex.EncodeToString(chain[0][:]) != "2d3ed0150be70d26dabe1fe2acba277352340a86dd60e8ddb8edf05ad34fa525" {
		t.Fatal("anchor")
	}
	for i := uint64(1); i <= 16; i++ {
		if !VerifyLink(chain[0], chain[i], i) || VerifyLink(chain[0], chain[i], i-1) {
			t.Fatal(i)
		}
	}
	if VerifyLink(digest{}, digest{}, 17) {
		t.Fatal("accepted oversize step")
	}
}

func TestSampleVectors(t *testing.T) {
	// For bound 10, lanes 0 and 5 are rejected. Lane 16 maps to 6.
	var draw [32]byte
	draw[15], draw[23], draw[31] = 5, 16, 19
	if x, ok := Sample(draw, 10); !ok || x != 6 {
		t.Fatal(x)
	}
	weights := []uint64{6, 0, 4}
	table, ok := Cumulative(weights)
	if !ok || hex.EncodeToString(table) != "00000000000000060000000000000006000000000000000a" {
		t.Fatal(table)
	}
	if i, ok := SampleWeighted(draw, weights); !ok || i != 2 {
		t.Fatal(i)
	}
	if i, ok := SampleWeighted(digest{}, weights); ok || i != 3 {
		t.Fatal("exhausted", i)
	}
	if x, ok := Sample(digest{}, 10); ok || x != 10 {
		t.Fatal("exhausted", x)
	}
	if _, ok := Sample(draw, 0); ok {
		t.Fatal("zero bound")
	}
	if x, ok := Sample(digest{}, 1<<63); !ok || x != 0 {
		t.Fatal("power of two")
	}
	for _, bad := range [][]uint64{nil, {0}, {math.MaxUint64, 1}, make([]uint64, 17)} {
		if _, ok := Cumulative(bad); ok {
			t.Fatal(bad)
		}
	}
}

func TestCommitmentVector(t *testing.T) {
	ctx, salt := digest{1}, digest{2}
	v := []byte("hello")
	h, ok := Commit(ctx, salt, v)
	if !ok || hex.EncodeToString(h[:]) != "e2843b6946eb777430c20b7e24215fe97553cd779d140ef3473a91a20ee761a1" {
		t.Fatal(h)
	}
	if other, _ := Commit(salt, ctx, v); other == h {
		t.Fatal("ambiguous fields")
	}
	if _, ok := Commit(ctx, salt, make([]byte, 1025)); ok {
		t.Fatal("oversize value")
	}
	h, salt, ok = NewCommitment(ctx, v)
	if check, valid := Commit(ctx, salt, v); !ok || !valid || check != h {
		t.Fatal("opening")
	}
}

func TestLogVectors(t *testing.T) {
	var l Log
	if _, err := l.Root(); err == nil {
		t.Fatal("empty checkpoint")
	}
	if err := l.Append(make([]byte, 1025)); err == nil {
		t.Fatal("oversize entry")
	}
	var roots [66]digest
	for n := uint64(1); n <= 65; n++ {
		if err := l.Append([]byte{byte('a' + n - 1)}); err != nil {
			t.Fatal(err)
		}
		root, err := l.Root()
		if err != nil {
			t.Fatal(err)
		}
		roots[n] = root
		for i := range n {
			entry := []byte{byte('a' + i)}
			p, err := l.Inclusion(i)
			if err != nil || !VerifyInclusion(root, n, i, entry, p) || VerifyInclusion(root, n, i, entry, append(bytes.Clone(p), make([]byte, 32)...)) {
				t.Fatalf("inclusion %d/%d", i, n)
			}
			if n == 5 && i == 4 && (hex.EncodeToString(root[:]) != "fe14a5426fbd70c0fa73f52342afed0da0bd23c4838662ccf6b88a3070ead97b" || hex.EncodeToString(p) != "33376a3bd63e9993708a84ddfe6c28ae58b83505dd1fed711bd924ec5a6239f0") {
				t.Fatal("five entries")
			}
			m := i + 1
			q, err := l.Consistency(m)
			if err != nil || !VerifyConsistency(roots[m], root, m, n, q) || VerifyConsistency(digest{}, root, m, n, q) {
				t.Fatalf("prefix %d/%d", m, n)
			}
			if len(q) > 0 {
				q[0] ^= 1
				if VerifyConsistency(roots[m], root, m, n, q) {
					t.Fatal("changed proof")
				}
			}
		}
	}
	if _, err := l.Inclusion(l.Size()); err == nil {
		t.Fatal("index")
	}
	if _, err := l.Consistency(0); err == nil {
		t.Fatal("prefix")
	}
}
