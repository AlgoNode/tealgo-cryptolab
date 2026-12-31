// The package kdf with raw bytes. The examples take arrays of fixed length, so a
// wrong length never reaches the package there. Only for tests.
//
//tealgo:app
package checks

import "github.com/AlgoNode/tealgo-cryptolab/kdf"

//tealgo:create
func Create() {}

//tealgo:method
func Hmac(key, message bytes) bytes { return kdf.HMAC(key, message) }

//tealgo:method
func Extractkey(salt, ikm bytes) bytes { return kdf.ExtractKey(salt, ikm) }

//tealgo:method
func Expand(prk, info bytes, size uint64) bytes { return kdf.Expand(prk, info, size) }

//tealgo:method
func Hkdf(salt, ikm, info bytes, size uint64) bytes { return kdf.HKDF(salt, ikm, info, size) }

//tealgo:clear
func Clear() bool { return true }
