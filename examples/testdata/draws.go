//tealgo:app global=4,0 local=1,2
package draws

import (
	"github.com/AlgoNode/tealgo-cryptolab/chaintree"
	"github.com/AlgoNode/tealgo-cryptolab/lottery"
)

//tealgo:create
func Create(first, slots, num, den uint64) {
	Assert(slots <= chaintree.Slots)
	lottery.Configure(first, slots, num, den)
}

//tealgo:method call OptIn
func Join(root [32]byte) { lottery.Join(root) }

//tealgo:method
func Reveal(slot uint64, link [32]byte, path [384]byte) bool {
	return lottery.RevealTree(slot, link, Encode(path))
}

//tealgo:clear
func Clear() bool { return true }
