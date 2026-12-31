//tealgo:app
package checkpoint

import "github.com/AlgoNode/tealgo-cryptolab/hashchain"

var anchor = Global[bytes]("anchor")
var last = Global[uint64]("last")

//tealgo:create
func Create(head [32]byte) {
	anchor = Encode(head)
	last = 0
}

//tealgo:method
func Advance(slot uint64, link [32]byte) {
	Assert(txn.Sender == app.Creator && slot > last, "unauthorized or spent")
	Assert(hashchain.Verify(anchor, Encode(link), slot-last), "invalid link")
	anchor = Encode(link)
	last = slot
}

//tealgo:clear
func Clear() bool { return true }
