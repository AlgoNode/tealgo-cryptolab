// Package sortedset authenticates uint64 values in a trusted, strictly
// increasing, full binary tree. The publisher must enforce sorted order.
// Experimental and not audited.
//
//tealgo:package
package sortedset

import "github.com/AlgoNode/tealgo-cryptolab/merkle"

func Contains(root bytes, depth, index, value uint64, path bytes) bool {
	return merkle.Verify(root, depth, index, Itob(value), path)
}

// Absent checks consecutive positions bracketing the query. A missing
// left or right path denotes the lower or upper boundary respectively.
// Index names the left value, or the first value at the lower boundary.
func Absent(root bytes, depth, index, value, left, right uint64, a, b bytes) bool {
	Assert(depth <= 20, "tree depth")
	if len(a) == 0 {
		return index == 0 && value < right && Contains(root, depth, 0, right, b)
	}
	if len(b) == 0 {
		return index+1 == (1<<depth) && left < value && Contains(root, depth, index, left, a)
	}
	return left < value && value < right && Contains(root, depth, index, left, a) && Contains(root, depth, index+1, right, b)
}

// Gap proves interior absence with one path shared by adjacent leaves.
// Below the first common parent the left branch always goes right, the
// right branch always goes left. The neighbors supply each other at the
// merge, so no sibling is needed there. Above it only one branch remains.
func Gap(root bytes, depth, index, value, left, right uint64, path bytes) bool {
	Assert(depth >= 8 && depth <= 20 && depth%4 == 0, "tree depth")
	Assert(index < (1<<depth)-1, "gap index")
	k := BitLen(index^(index+1)) - 1
	Assert(len(path) == (depth+k-1)*32, "gap width")
	if value <= left || value >= right {
		return false
	}
	a := merkle.Leaf(Itob(left))
	b := merkle.Leaf(Itob(right))
	for j := range k {
		a = Hash(sha256, FromHex("00000005")+Extract(path, 64*j, 32)+a)
		b = Hash(sha256, FromHex("00000005")+b+Extract(path, 64*j+32, 32))
	}
	node := Hash(sha256, FromHex("00000005")+a+b)
	for j := k + 1; j < depth; j++ {
		sibling := Extract(path, (j+k-1)*32, 32)
		if GetBit(index, j) == 0 {
			node = Hash(sha256, FromHex("00000005")+node+sibling)
		} else {
			node = Hash(sha256, FromHex("00000005")+sibling+node)
		}
	}
	return node == root
}
