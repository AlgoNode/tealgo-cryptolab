package cryptolab

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"testing"
)

// Crypto Notes 13, d-hash Rust tests/data/trees.txt, rows 1, 2 and 9.
// Pin the proof digests as well as the independently generated outputs.
func TestRustTable(t *testing.T) {
	seed, _ := hex.DecodeString("2602205dd29b3789ffa1e59410f6fdf3eb39b5c31fb63abc199b33d06af5824a")
	table := NewTable([32]byte(seed))
	key := table.PublicKey()
	if fmt.Sprintf("%x", key) != "4925d957e2942a91aca6d6364303d1377adb48d490da241f5e059690099fdc56b5d645aa53b6f52db757810511d2fc4c" {
		t.Fatalf("key %x", key)
	}
	for _, v := range []struct {
		slot               uint64
		msg, proof, output string
	}{
		{337357, "", "494414ef3bea0a7fef57aafb767a897bce49e0076eb5045b469928dab5273ba2", "f5d8728a15941d1999f3fab24e880552b6d0a2e8d7660ef241f4c17b03f8deda"},
		{385375, "c15c0289ec2d0a9167ec8e65a18debbe5e5532fbeea293f80bc942ee9086c171b9b501d1d854bb7180021590ff0b4dc3a5", "22020250a90646c7ecd272f9cb38e3941aedc2302317dae142ce25e98064222b", "dd716896b4bb859f218bc81990a8b415c01b9bea2874463d64d36080425cbaac"},
	} {
		msg, _ := hex.DecodeString(v.msg)
		proof, ok := table.Open(v.slot)
		if !ok || fmt.Sprintf("%x", sha256.Sum256(proof[:])) != v.proof {
			t.Fatal(v.slot)
		}
		out, ok := Verify20(key, v.slot, msg, proof[:])
		if !ok || fmt.Sprintf("%x", out) != v.output {
			t.Fatalf("%x", out)
		}
		proof[0] ^= 1
		if _, ok := Verify20(key, v.slot, msg, proof[:]); ok {
			t.Fatal("altered proof")
		}
	}
	if _, ok := table.Open(1 << 20); ok {
		t.Fatal("index")
	}
}

func TestTrees(t *testing.T) {
	for _, depth := range []uint64{8, 12, 16, 20} {
		values := make([][]byte, 1<<depth)
		for i := range values {
			values[i] = binary.BigEndian.AppendUint64(nil, uint64(i))
		}
		tree, err := NewTree(values)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range []uint64{0, 31, 1<<depth - 1} {
			path, ok := tree.Path(i)
			if !ok || !Verify(tree.Root(), depth, i, values[i], path) || Verify(tree.Root(), depth, i^1, values[i], path) {
				t.Fatal(depth, i)
			}
		}
	}
	if _, err := NewSet(make([]uint64, 256)); err == nil {
		t.Fatal("duplicate")
	}
	if _, err := NewTree(nil); err == nil {
		t.Fatal("empty")
	}
	c := NewChains([32]byte{9})
	for _, i := range []uint64{0, 1, 7, 8, 9, 32768, 32769} {
		x, path, ok := c.Open(i)
		if ok != (i >= 1 && i <= 32768) || VerifyChain(c.Root(), i, x, path[:]) != ok || VerifyChain(c.Root(), i+1, x, path[:]) {
			t.Fatal(i)
		}
	}
}

// The links of a lottery become public. With one seed for both they must not show
// the secrets of a table.
func TestSeedOfTableAndChains(t *testing.T) {
	seed := [32]byte{9}
	table, chains := NewTable(seed), NewChains(seed)
	for _, i := range []uint64{0, 1, 4095} {
		link, _, _ := chains.Open(8 * (i + 1))
		proof, _ := table.Open(i)
		if [16]byte(link[:16]) == [16]byte(proof[:16]) {
			t.Fatal("slot", i)
		}
		if _, ok := Verify20(table.PublicKey(), i, nil, append(link[:16:16], proof[16:]...)); ok {
			t.Fatal("a link opens slot", i)
		}
	}
}

func TestSharedPaths(t *testing.T) {
	values := make([]uint64, 256)
	for i := range values {
		values[i] = uint64(2*i + 1)
	}
	tree, err := NewSet(values)
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(0); i < 255; i++ {
		proof, ok := tree.GapPath(i)
		l, r := values[i], values[i+1]
		if !ok || !VerifyGap(tree.Root(), 8, i, l+1, l, r, proof) {
			t.Fatal(i)
		}
		for _, bad := range [][]byte{proof[:len(proof)-1], append(proof, 0), nil} {
			if VerifyGap(tree.Root(), 8, i, l+1, l, r, bad) {
				t.Fatal("width", i)
			}
		}
		if VerifyGap(tree.Root(), 8, i, l, l, r, proof) || VerifyGap(tree.Root(), 8, i, r, l, r, proof) || VerifyGap(tree.Root(), 8, i^1, l+1, l, r, proof) {
			t.Fatal("bounds", i)
		}
		proof[len(proof)-1] ^= 1
		if VerifyGap(tree.Root(), 8, i, l+1, l, r, proof) {
			t.Fatal("path", i)
		}
	}
	for _, i := range []uint64{255, 256, ^uint64(0)} {
		if _, ok := tree.GapPath(i); ok {
			t.Fatal("invalid index", i)
		}
	}
}
