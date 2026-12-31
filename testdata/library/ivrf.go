// The package ivrf with raw bytes. The examples take arrays of fixed length, so a
// wrong length never reaches the package there. Only for tests.
//
//tealgo:app
package checks

import "github.com/AlgoNode/tealgo-cryptolab/ivrf"

//tealgo:create
func Create() {}

//tealgo:method
func Verify20(key bytes, slot uint64, message, proof bytes) bytes {
	return ivrf.Verify20(key, slot, message, proof)
}

//tealgo:clear
func Clear() bool { return true }
