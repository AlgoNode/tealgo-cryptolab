//tealgo:app
package lms

import "github.com/AlgoNode/tealgo-cryptolab/hashsig"

var key = Global[bytes]("key")

//tealgo:create
func Create(pk [56]byte) { key = Encode(pk) }

//tealgo:method
func Verify(message bytes, sig [2508]byte) bool {
	// Cover the digest and checksum, then reserve for the actual chain lengths.
	EnsureBudget(1200, GroupCredit)
	steps := hashsig.Steps10(key, message, Encode(sig))
	EnsureBudget(6800+20*steps, GroupCredit)
	return hashsig.Verify10(key, message, Encode(sig))
}

//tealgo:clear
func Clear() bool { return true }
