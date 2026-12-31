// The package hybrid with raw bytes. The examples take arrays of fixed length, so a
// wrong length never reaches the package there. Only for tests.
//
//tealgo:app
package checks

import "github.com/AlgoNode/tealgo-cryptolab/hybrid"

//tealgo:create
func Create() {}

//tealgo:method
func Action65(pair bytes, nonce uint64, digest, sig, key, edSig, edKey bytes) bool {
	return hybrid.Action65(pair, nonce, digest, sig, key, edSig, edKey)
}

//tealgo:clear
func Clear() bool { return true }
