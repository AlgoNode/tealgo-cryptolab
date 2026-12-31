// The package hashsig with raw bytes. The examples take arrays of fixed length, so a
// wrong length never reaches the package there. Only for tests.
//
//tealgo:app
package checks

import "github.com/AlgoNode/tealgo-cryptolab/hashsig"

//tealgo:create
func Create() {}

//tealgo:method
func Steps10(pk, message, sig bytes) uint64 { return hashsig.Steps10(pk, message, sig) }

//tealgo:method
func Verify10(pk, message, sig bytes) bool { return hashsig.Verify10(pk, message, sig) }

//tealgo:clear
func Clear() bool { return true }
