// The package hashchain with raw bytes. The examples take arrays of fixed length, so a
// wrong length never reaches the package there. Only for tests.
//
//tealgo:app
package checks

import "github.com/AlgoNode/tealgo-cryptolab/hashchain"

//tealgo:create
func Create() {}

//tealgo:method
func Advance(link bytes, steps uint64) bytes { return hashchain.Advance(link, steps) }

//tealgo:method
func Verify(anchor, link bytes, steps uint64) bool {
	return hashchain.Verify(anchor, link, steps)
}

//tealgo:clear
func Clear() bool { return true }
