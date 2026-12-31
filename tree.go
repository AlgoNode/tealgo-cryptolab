// Package cryptolab prepares experimental TealGo proofs off chain.
// Use independent, fresh random seeds and protect them as private keys.
package cryptolab

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

type digest = [32]byte

func hash(domain uint32, chunks ...[]byte) digest {
	h := sha256.New()
	h.Write(binary.BigEndian.AppendUint32(nil, domain))
	for _, part := range chunks {
		h.Write(part)
	}
	var out digest
	h.Sum(out[:0])
	return out
}

func word(i uint64) []byte { return binary.BigEndian.AppendUint32(nil, uint32(i)) }

// Tree stores an ordered full tree. Nodes start at index 1.
type Tree struct{ nodes []digest }

func build(count int, leaf func(int) digest) *Tree {
	nodes := make([]digest, 2*count)
	for i := range count {
		nodes[count+i] = leaf(i)
	}
	for i := count - 1; i > 0; i-- {
		nodes[i] = hash(5, nodes[2*i][:], nodes[2*i+1][:])
	}
	return &Tree{nodes}
}

func valid(n int) bool { return n == 1<<8 || n == 1<<12 || n == 1<<16 || n == 1<<20 }

// NewTree hashes each value using the merkle.Leaf encoding.
func NewTree(values [][]byte) (*Tree, error) {
	if !valid(len(values)) {
		return nil, errors.New("unsupported leaf count")
	}
	for _, v := range values {
		if len(v) > 4092 {
			return nil, errors.New("leaf exceeds AVM width")
		}
	}
	return build(len(values), func(i int) digest { return hash(4, values[i]) }), nil
}

// NewSet enforces the sortedset publisher invariant.
func NewSet(values []uint64) (*Tree, error) {
	if !valid(len(values)) {
		return nil, errors.New("unsupported set size")
	}
	for i := 1; i < len(values); i++ {
		if values[i] <= values[i-1] {
			return nil, errors.New("set must increase strictly")
		}
	}
	return build(len(values), func(i int) digest { return hash(4, binary.BigEndian.AppendUint64(nil, values[i])) }), nil
}

func (t *Tree) Root() [32]byte { return t.nodes[1] }

// Path returns ordered siblings for a zero-based index.
func (t *Tree) Path(index uint64) ([]byte, bool) {
	n := uint64(len(t.nodes) / 2)
	if index >= n {
		return nil, false
	}
	var out []byte
	for i := n + index; i > 1; i >>= 1 {
		out = append(out, t.nodes[i^1][:]...)
	}
	return out, true
}

func fold(node digest, index uint64, path []byte) digest {
	for len(path) > 0 {
		if index&1 == 0 {
			node = hash(5, node[:], path[:32])
		} else {
			node = hash(5, path[:32], node[:])
		}
		path = path[32:]
		index >>= 1
	}
	return node
}

func Verify(root [32]byte, depth, index uint64, value, path []byte) bool {
	return depth <= 20 && valid(1<<depth) && index < 1<<depth && len(value) <= 4092 && len(path) == int(32*depth) && fold(hash(4, value), index, path) == root
}

// Table caches all 2^20 leaves and their parents in 64 MiB.
type Table struct {
	seed digest
	key  [48]byte
	tree *Tree
}

func NewTable(seed [32]byte) *Table {
	t := &Table{seed: seed}
	salt := hash(1, seed[:])
	copy(t.key[:16], salt[:16])
	t.tree = build(1<<20, func(i int) digest {
		ix := word(uint64(i))
		secret := hash(2, seed[:], ix)
		return hash(4, salt[:16], ix, secret[:16])
	})
	root := t.tree.Root()
	copy(t.key[16:], root[:])
	return t
}

func (t *Table) PublicKey() [48]byte { return t.key }

// Open discloses a slot for all messages. Never reuse a slot.
func (t *Table) Open(slot uint64) ([656]byte, bool) {
	var out [656]byte
	path, ok := t.tree.Path(slot)
	if !ok {
		return out, false
	}
	s := hash(2, t.seed[:], word(slot))
	copy(out[:16], s[:16])
	copy(out[16:], path)
	return out, true
}

func Verify20(key [48]byte, slot uint64, message, proof []byte) ([32]byte, bool) {
	if slot >= 1<<20 || len(message) > 4012 || len(proof) != 656 {
		return digest{}, false
	}
	ix := word(slot)
	leaf := hash(4, key[:16], ix, proof[:16])
	if fold(leaf, slot, proof[16:]) != [32]byte(key[16:]) {
		return digest{}, false
	}
	return hash(6, key[:], ix, word(1), proof[:16], binary.BigEndian.AppendUint64(nil, uint64(len(message))), message), true
}

// Chains uses 4096 independent eight-link chains. Its root is passed to lottery.Join.
type Chains struct {
	seed digest
	tree *Tree
}

func link(seed digest, i, steps uint64) digest {
	x := hash(7, seed[:], word(i)) // not tag 2, or an open link shows a secret of a Table of the same seed
	for range steps {
		x = hash(3, x[:])
	}
	return x
}

func NewChains(seed [32]byte) *Chains {
	return &Chains{seed, build(4096, func(i int) digest { return link(seed, uint64(i), 8) })}
}

func (c *Chains) Root() [32]byte { return c.tree.Root() }

// Open returns the link and path for a one-based lottery slot.
func (c *Chains) Open(slot uint64) ([32]byte, [384]byte, bool) {
	if slot == 0 || slot > 32768 {
		return digest{}, [384]byte{}, false
	}
	i := (slot - 1) / 8
	path, _ := c.tree.Path(i)
	return link(c.seed, i, 7-(slot-1)%8), [384]byte(path), true
}

func VerifyChain(root [32]byte, slot uint64, x [32]byte, path []byte) bool {
	if slot == 0 || slot > 32768 || len(path) != 384 {
		return false
	}
	for range (slot-1)%8 + 1 {
		x = hash(3, x[:])
	}
	return fold(x, (slot-1)/8, path) == root
}

// VerifyAbsent checks adjacent positions or an endpoint in a trusted sorted
// tree. Use an empty path for the missing neighbor at either boundary.
func VerifyAbsent(root [32]byte, depth, index, value, left, right uint64, a, b []byte) bool {
	if depth > 20 || index >= 1<<depth {
		return false
	}
	contains := func(i, x uint64, path []byte) bool {
		return Verify(root, depth, i, binary.BigEndian.AppendUint64(nil, x), path)
	}
	if len(a) == 0 {
		return index == 0 && value < right && contains(0, right, b)
	}
	if len(b) == 0 {
		return index+1 == 1<<depth && left < value && contains(index, left, a)
	}
	return left < value && value < right && contains(index, left, a) && contains(index+1, right, b)
}

// GapPath returns the compact proof for index and index+1 in a sorted tree.
// Each pair below the merge is the left then right branch's sibling.
// The rest is the ordinary path from the common parent to the root.
func (t *Tree) GapPath(index uint64) ([]byte, bool) {
	n := uint64(len(t.nodes) / 2)
	if index >= n || index+1 == n {
		return nil, false
	}
	i := n + index
	var path []byte
	for i&1 != 0 {
		path = append(path, t.nodes[i-1][:]...)
		path = append(path, t.nodes[i+2][:]...)
		i >>= 1
	}
	for i >>= 1; i > 1; i >>= 1 {
		path = append(path, t.nodes[i^1][:]...)
	}
	return path, true
}

// VerifyGap checks an interior absence proof under a trusted sorted root.
func VerifyGap(root [32]byte, depth, index, value, left, right uint64, path []byte) bool {
	if depth > 20 || !valid(1<<depth) || index >= (1<<depth)-1 || value <= left || value >= right {
		return false
	}
	a := hash(4, binary.BigEndian.AppendUint64(nil, left))
	b := hash(4, binary.BigEndian.AppendUint64(nil, right))
	for index&1 != 0 {
		if len(path) < 64 {
			return false
		}
		a = hash(5, path[:32], a[:])
		b = hash(5, b[:], path[32:64])
		path = path[64:]
		depth--
		index >>= 1
	}
	return len(path) == int(depth-1)*32 && fold(hash(5, a[:], b[:]), index>>1, path) == root
}
