//tealgo:app
package joint

import "github.com/AlgoNode/tealgo-cryptolab/hybrid"

var owners = Global[bytes]("owners")
var next = Global[uint64]("next")
var latest = Global[bytes]("latest")

//tealgo:create
func Create(pair [32]byte) {
	owners = Encode(pair)
	next = 0
}

//tealgo:method
func Record(nonce uint64, digest [32]byte, sig [3309]byte, key [1952]byte, edSig [64]byte, edKey [32]byte) {
	Assert(nonce == next, "spent nonce")
	EnsureBudget(7800, GroupCredit)
	Assert(hybrid.Action65(owners, nonce, Encode(digest), Encode(sig), Encode(key), Encode(edSig), Encode(edKey)), "invalid signature")
	next = nonce + 1
	latest = Encode(digest)
}

//tealgo:clear
func Clear() bool { return true }
