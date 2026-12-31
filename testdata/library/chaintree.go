// The package chaintree with raw bytes. The examples take arrays of fixed length, so a
// wrong length never reaches the package there. Only for tests.
//
//tealgo:app
package checks

import "github.com/AlgoNode/tealgo-cryptolab/chaintree"

//tealgo:create
func Create() {}

//tealgo:method
func Verify(root bytes, slot uint64, link, path bytes) bool {
	return chaintree.Verify(root, slot, link, path)
}

//tealgo:clear
func Clear() bool { return true }
