// Package ivrf implements the 2^20-slot Merkle table from Crypto Notes 13.
// Opening a slot discloses its result for every message at that slot.
// Experimental and not audited.
//
//tealgo:package
package ivrf

import "github.com/AlgoNode/tealgo-cryptolab/merkle"

const slots uint64 = 1 << 20

// Verify20 checks the salt, leaf and ordered path against a registered key.
// Invalid openings reject. The caller chooses the message before disclosure.
func Verify20(key bytes, slot uint64, message, proof bytes) bytes {
	Assert(len(key) == 48 && len(proof) == 656, "table widths")
	Assert(slot < slots && len(message) <= 4012, "table input")
	secret := Extract(proof, 0, 16)
	ix := Extract(Itob(slot), 4, 4)
	leaf := merkle.Leaf(Extract(key, 0, 16) + ix + secret)
	Assert(merkle.Root(leaf, slot, Extract(proof, 16, 640)) == Extract(key, 16, 32), "table path")
	return Hash(sha256, FromHex("00000006")+key+ix+FromHex("00000001")+secret+Itob(len(message))+message)
}
