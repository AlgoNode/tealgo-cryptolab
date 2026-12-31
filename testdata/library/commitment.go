// The package commitment with raw bytes. The examples take arrays of fixed length, so a
// wrong length never reaches the package there. Only for tests.
//
//tealgo:app
package checks

import "github.com/AlgoNode/tealgo-cryptolab/commitment"

//tealgo:create
func Create() {}

//tealgo:method
func Digest(context, salt, value bytes) bytes {
	return commitment.Digest(context, salt, value)
}

//tealgo:method
func Verify(expected, context, salt, value bytes) bool {
	return commitment.Verify(expected, context, salt, value)
}

//tealgo:clear
func Clear() bool { return true }
