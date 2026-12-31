//tealgo:app
package derive

import "github.com/AlgoNode/tealgo-cryptolab/kdf"

//tealgo:create
func Create() {}

//tealgo:readonly
func Mac(key, message bytes) bytes { return kdf.HMAC(key, message) }

//tealgo:method
func Derive(salt, ikm, info bytes, size uint64) bytes {
	// SHA-256 charges per 64 input bytes. Bound the variable work by
	// counting info once for each of the four possible output blocks.
	if len(salt)+len(ikm)+4*len(info) > 8192 {
		EnsureBudget(1050, GroupCredit)
	}
	return kdf.HKDF(salt, ikm, info, size)
}

//tealgo:clear
func Clear() bool { return true }
