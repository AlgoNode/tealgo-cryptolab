// One entry per opted-in address. No prizes or transfers.
//
//tealgo:app global=4,0 local=1,2
package draws

import "github.com/AlgoNode/tealgo-cryptolab/lottery"

//tealgo:create
func Create(firstRound, slots, numerator, denominator uint64) {
	lottery.Configure(firstRound, slots, numerator, denominator)
}

//tealgo:method call OptIn
func Join(head [32]byte) {
	lottery.Join(head)
}

//tealgo:method
func Reveal(slot uint64, proof [32]byte) bool {
	return lottery.Reveal(slot, proof)
}

//tealgo:method
func Forfeit(slot uint64, proof [32]byte) {
	lottery.Forfeit(slot, proof)
}

//tealgo:clear
func Clear() bool { return true }
