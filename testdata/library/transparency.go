// The package transparency with raw bytes. The examples take arrays of fixed length, so a
// wrong length never reaches the package there. Only for tests.
//
//tealgo:app
package checks

import "github.com/AlgoNode/tealgo-cryptolab/transparency"

//tealgo:create
func Create() {}

//tealgo:method
func Includes(root bytes, size, index uint64, entry, path bytes) bool {
	return transparency.Includes(root, size, index, entry, path)
}

//tealgo:method
func Consistent(oldRoot, newRoot bytes, oldSize, newSize uint64, path bytes) bool {
	return transparency.Consistent(oldRoot, newRoot, oldSize, newSize, path)
}

//tealgo:clear
func Clear() bool { return true }
