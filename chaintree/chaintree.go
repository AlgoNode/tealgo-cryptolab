// Package chaintree authenticates 4096 independent eight-link chains under
// one root. Slots are 1-based. One opening exposes its chain's earlier links.
// Experimental and not audited.
//
//tealgo:package
package chaintree

import "github.com/AlgoNode/tealgo-cryptolab/merkle"

const Slots uint64 = 1 << 15

// Verify authenticates the link and its path. Applications must enforce
// their own round, sender and replay policy.
func Verify(root bytes, slot uint64, link, path bytes) bool {
	Assert(slot > 0 && slot <= Slots, "chain slot")
	Assert(len(link) == 32 && len(path) == 384, "chain widths")
	x := link
	for range (slot-1)%8 + 1 {
		x = Hash(sha256, FromHex("00000003")+x)
	}
	return merkle.Root(x, (slot-1)/8, path) == root
}
