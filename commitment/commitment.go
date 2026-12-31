// Package commitment checks domain-separated SHA-256 commitments. Keep a
// fresh secret salt per value and fix the context before accepting a digest.
// Experimental and not audited.
//
//tealgo:package
package commitment

func Digest(context, salt, value bytes) bytes {
	Assert(len(context) == 32 && len(salt) == 32 && len(value) <= 1024, "commitment input")
	return Hash(sha256, "CryptoLab/commit/v1"+context+salt+Itob(len(value))+value)
}

func Verify(expected, context, salt, value bytes) bool {
	Assert(len(expected) == 32, "commitment width")
	return Digest(context, salt, value) == expected
}
