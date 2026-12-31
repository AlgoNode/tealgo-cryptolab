//tealgo:app
package action

import "github.com/AlgoNode/tealgo-cryptolab/pqauth"

var owner = Global[bytes]("owner")
var next = Global[uint64]("next")
var latest = Global[bytes]("latest")

//tealgo:create
func Create(keyHash [32]byte) {
	owner = Encode(keyHash)
	next = 0
}

//tealgo:method
func Record(nonce uint64, digest [32]byte, sig [3309]byte, key [1952]byte) {
	Assert(nonce == next, "spent nonce")
	Assert(Hash(sha256, Encode(key)) == owner, "unknown owner")
	EnsureBudget(6200, GroupCredit)
	Assert(pqauth.Action65(app.ID, nonce, Encode(digest), Encode(sig), Encode(key)), "signature")
	next = nonce + 1
	latest = Encode(digest)
}

//tealgo:clear
func Clear() bool { return true }
