// The package pqauth with raw bytes. The examples take arrays of fixed length, so a
// wrong length never reaches the package there. Only for tests.
//
//tealgo:app
package checks

import "github.com/AlgoNode/tealgo-cryptolab/pqauth"

//tealgo:create
func Create() {}

//tealgo:method
func Pay44(id, sig, key bytes) bool { return pqauth.Pay44(id, sig, key) }

//tealgo:method
func Pay65(id, sig, key bytes) bool { return pqauth.Pay65(id, sig, key) }

//tealgo:method
func Hybrid(id, sig, key, edSig, edKey bytes) bool {
	return pqauth.Hybrid(id, sig, key, edSig, edKey)
}

//tealgo:method
func Quorum65(id, owners bytes, m uint64, a, sa, b, sb, c, sc bytes) bool {
	return pqauth.Quorum65(id, owners, m, a, sa, b, sb, c, sc)
}

//tealgo:method
func Action65(appID, nonce uint64, digest, sig, key bytes) bool {
	return pqauth.Action65(appID, nonce, digest, sig, key)
}

//tealgo:clear
func Clear() bool { return true }
