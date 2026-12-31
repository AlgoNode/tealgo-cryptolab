// The package lottery with both of its schemes and an opt-in that does not
// join. An application for players exposes only one scheme. Only for tests.
//
//tealgo:app global=4,0 local=1,2
package checks

import "github.com/AlgoNode/tealgo-cryptolab/lottery"

//tealgo:create
func Create() {}

//tealgo:method
func Configure(firstRound, slots, num, den uint64) {
	lottery.Configure(firstRound, slots, num, den)
}

//tealgo:method call OptIn
func Join(head [32]byte) { lottery.Join(head) }

//tealgo:method
func Rejoin(head [32]byte) { lottery.Join(head) }

//tealgo:method call OptIn
func Enter() {}

//tealgo:method
func Reveal(slot uint64, proof [32]byte) bool { return lottery.Reveal(slot, proof) }

//tealgo:method
func Forfeit(slot uint64, proof [32]byte) { lottery.Forfeit(slot, proof) }

//tealgo:method
func Revealtree(slot uint64, proof [32]byte, path bytes) bool {
	return lottery.RevealTree(slot, proof, path)
}

//tealgo:method
func Wins(score, num, den uint64) bool { return lottery.Wins(score, num, den) }

//tealgo:clear
func Clear() bool { return true }
