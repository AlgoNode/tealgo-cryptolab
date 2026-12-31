// Package kdf implements HMAC and HKDF with SHA-256 on public inputs.
// Never put a secret in a contract, its arguments or its state.
// Experimental and not audited.
//
//tealgo:package
package kdf

func HMAC(key, message bytes) bytes {
	Assert(len(message) <= 4032, "HMAC message")
	if len(key) > 64 {
		key = Hash(sha256, key)
	}
	block := key + ZeroBytes(64-len(key))
	inner := Hash(sha256, BytesXor(block, FromHex("36363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636"))+message)
	return Hash(sha256, BytesXor(block, FromHex("5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c"))+inner)
}

func ExtractKey(salt, ikm bytes) bytes { return HMAC(salt, ikm) }

// Expand returns 1 to 128 bytes from a SHA-256 PRK.
func Expand(prk, info bytes, size uint64) bytes {
	Assert(len(prk) == 32 && len(info) <= 3999 && size > 0 && size <= 128, "HKDF input")
	out := ""
	block := ""
	for i := 1; i < (size+31)/32+1; i++ {
		block = HMAC(prk, block+info+Extract(Itob(i), 7, 1))
		out += block
	}
	return Extract(out, 0, size)
}

func HKDF(salt, ikm, info bytes, size uint64) bytes {
	return Expand(ExtractKey(salt, ikm), info, size)
}
