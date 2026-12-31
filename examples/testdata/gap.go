//tealgo:app
package gaps

import "github.com/AlgoNode/tealgo-cryptolab/sortedset"

var root = Global[bytes]("root")
var depth = Global[uint64]("depth")

//tealgo:create
func Create(r [32]byte, levels uint64) {
	Assert(levels == 8 || levels == 12 || levels == 16 || levels == 20, "tree depth")
	root = Encode(r)
	depth = levels
}

//tealgo:method
func Gap(index, value, left, right uint64, path bytes) bool {
	if depth > 12 || depth == 12 && index%2 != 0 {
		EnsureBudget(1250, GroupCredit)
	}
	return sortedset.Gap(root, depth, index, value, left, right, path)
}

//tealgo:clear
func Clear() bool { return true }
