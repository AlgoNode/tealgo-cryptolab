//tealgo:app
package opening

import "github.com/AlgoNode/tealgo-cryptolab/commitment"

var expected = Global[bytes]("expected")
var purpose = Global[bytes]("purpose")
var spent = Global[uint64]("spent")

//tealgo:create
func Create(context, digest [32]byte) {
	purpose = Encode(context)
	expected = Encode(digest)
	spent = 0
}

//tealgo:method
func Reveal(salt [32]byte, value bytes) {
	Assert(txn.Sender == app.Creator && spent == 0, "unauthorized or spent")
	Assert(commitment.Verify(expected, purpose, Encode(salt), value), "invalid opening")
	spent = 1
}

//tealgo:clear
func Clear() bool { return true }
