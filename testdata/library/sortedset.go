// The package sortedset with raw bytes. The examples take arrays of fixed length, so a
// wrong length never reaches the package there. Only for tests.
//
//tealgo:app
package checks

import "github.com/AlgoNode/tealgo-cryptolab/sortedset"

//tealgo:create
func Create() {}

//tealgo:method
func Contains(root bytes, depth, index, value uint64, path bytes) bool {
	return sortedset.Contains(root, depth, index, value, path)
}

//tealgo:method
func Absent(root bytes, depth, index, value, left, right uint64, a, b bytes) bool {
	return sortedset.Absent(root, depth, index, value, left, right, a, b)
}

//tealgo:method
func Gap(root bytes, depth, index, value, left, right uint64, path bytes) bool {
	return sortedset.Gap(root, depth, index, value, left, right, path)
}

//tealgo:clear
func Clear() bool { return true }
