//tealgo:app
package erasure

import "github.com/AlgoNode/tealgo-cryptolab/reedsolomon"

//tealgo:create
func Create() {}

//tealgo:readonly
func Encode(data bytes) bytes { return reedsolomon.Encode(data) }

//tealgo:method
func RecoverSymbol(points bytes, index uint64) uint64 {
	EnsureBudget(1290, GroupCredit)
	return reedsolomon.Recover(points, index)
}

//tealgo:clear
func Clear() bool { return true }
