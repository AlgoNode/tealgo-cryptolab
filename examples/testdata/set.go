//tealgo:app
package registry

import "github.com/AlgoNode/tealgo-cryptolab/sortedset"

var root = Global[bytes]("root")

//tealgo:create
func Create(r [32]byte) { root = Encode(r) }

//tealgo:readonly
func Absent(index, value, left, right uint64, a, b bytes) bool {
	return sortedset.Absent(root, 8, index, value, left, right, a, b)
}

//tealgo:readonly
func Contains(index, value uint64, path bytes) bool {
	return sortedset.Contains(root, 8, index, value, path)
}

//tealgo:clear
func Clear() bool { return true }
