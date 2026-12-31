//tealgo:app
package auditlog

import "github.com/AlgoNode/tealgo-cryptolab/transparency"

var root = Global[bytes]("root")
var size = Global[uint64]("size")

//tealgo:create
func Create(count uint64, digest [32]byte) {
	Assert(count > 0 && count <= transparency.MaxSize)
	root = Encode(digest)
	size = count
}

//tealgo:method
func Includes(index uint64, entry, path bytes) bool {
	if size > 256 {
		EnsureBudget(1250, GroupCredit)
	}
	return transparency.Includes(root, size, index, entry, path)
}

//tealgo:method
func Extend(count uint64, digest [32]byte, path bytes) {
	Assert(txn.Sender == app.Creator && count > size && count <= transparency.MaxSize)
	if count > 16_384 {
		EnsureBudget(1800, GroupCredit)
	} else if count > 64 {
		EnsureBudget(1250, GroupCredit)
	}
	Assert(transparency.Consistent(root, Encode(digest), size, count, path), "inconsistent log")
	root = Encode(digest)
	size = count
}

//tealgo:clear
func Clear() bool { return true }
