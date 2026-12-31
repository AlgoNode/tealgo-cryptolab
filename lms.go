package cryptolab

import (
	"crypto/sha256"
	"encoding/binary"
)

// VerifyLMS verifies the RFC 8554 H10/W4 combination accepted by
// hashsig.Verify10. The application supplies the trusted public key.
func VerifyLMS(pk, message, sig []byte) bool {
	be := binary.BigEndian
	if len(pk) != 56 || len(sig) != 2508 || len(message) > 4042 ||
		be.Uint32(pk) != 6 || be.Uint32(pk[4:]) != 3 || be.Uint32(sig[4:]) != 3 || be.Uint32(sig[2184:]) != 6 {
		return false
	}
	q := be.Uint32(sig)
	if q >= 1024 {
		return false
	}
	prefix := func(n uint32, domain uint16) []byte {
		b := append([]byte(nil), pk[8:24]...)
		return be.AppendUint16(be.AppendUint32(b, n), domain)
	}
	input := append(prefix(q, 0x8181), sig[8:40]...)
	digest := sha256.Sum256(append(input, message...))
	var digits []byte
	var sum uint16
	for _, b := range digest {
		digits = append(digits, b>>4, b&15)
		sum += 30 - uint16(b>>4) - uint16(b&15)
	}
	digits = append(digits, byte(sum>>8), byte(sum>>4)&15, byte(sum)&15)
	body := prefix(q, 0x8080)
	for i, start := range digits {
		x := [32]byte(sig[40+32*i:])
		for j := start; j < 15; j++ {
			msg := append(prefix(q, uint16(i)), j)
			x = sha256.Sum256(append(msg, x[:]...))
		}
		body = append(body, x[:]...)
	}
	k := sha256.Sum256(body)
	r := q + 1024
	node := sha256.Sum256(append(prefix(r, 0x8282), k[:]...))
	for path := sig[2188:]; r > 1; path = path[32:] {
		left, right := node[:], path[:32]
		if r&1 != 0 {
			left, right = right, left
		}
		r >>= 1
		node = sha256.Sum256(append(append(prefix(r, 0x8383), left...), right...))
	}
	return node == [32]byte(pk[24:])
}
