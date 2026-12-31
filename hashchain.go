package cryptolab

import "crypto/sha256"

// Advance applies 1..16 SHA-256 steps to a 32-byte link.
func Advance(link [32]byte, steps uint64) ([32]byte, bool) {
	if steps < 1 || steps > 16 {
		return digest{}, false
	}
	for range steps {
		link = sha256.Sum256(link[:])
	}
	return link, true
}

// VerifyLink checks a bounded step from an authenticated checkpoint.
func VerifyLink(anchor, link [32]byte, steps uint64) bool {
	h, ok := Advance(link, steps)
	return ok && h == anchor
}
