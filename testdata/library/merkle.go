// The package merkle with raw bytes. The examples take arrays of fixed length, so a
// wrong length never reaches the package there. Only for tests.
//
//tealgo:app
package checks

import "github.com/AlgoNode/tealgo-cryptolab/merkle"

//tealgo:create
func Create() {}

//tealgo:method
func Leaf(value bytes) bytes { return merkle.Leaf(value) }

//tealgo:method
func Root(node bytes, index uint64, path bytes) bytes { return merkle.Root(node, index, path) }

//tealgo:method
func Verify(want bytes, depth, index uint64, value, path bytes) bool {
	return merkle.Verify(want, depth, index, value, path)
}

//tealgo:clear
func Clear() bool { return true }
