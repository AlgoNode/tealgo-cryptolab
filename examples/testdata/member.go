//tealgo:app
package membership

import "github.com/AlgoNode/tealgo-cryptolab/merkle"

var depth = Global[uint64]("depth")
var root = Global[bytes]("root")

//tealgo:create
func Create(r [32]byte, levels uint64) {
	Assert(levels == 8 || levels == 12 || levels == 16 || levels == 20, "unsupported height")
	depth = levels
	root = Encode(r)
}

//tealgo:readonly
func Check(index uint64, value [32]byte, path bytes) bool {
	return merkle.Verify(root, depth, index, Encode(value), path)
}

//tealgo:clear
func Clear() bool { return true }
