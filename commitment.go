package cryptolab

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
)

// Commit computes the digest for an existing opening. Use NewCommitment
// for a fresh salt. Bind context to the specific application and purpose.
func Commit(context, salt [32]byte, value []byte) ([32]byte, bool) {
	if len(value) > 1024 {
		return digest{}, false
	}
	h := sha256.New()
	h.Write([]byte("CryptoLab/commit/v1"))
	h.Write(context[:])
	h.Write(salt[:])
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(value))))
	h.Write(value)
	return digest(h.Sum(nil)), true
}

// NewCommitment returns a public digest and a secret opening salt.
func NewCommitment(context [32]byte, value []byte) (commitment, salt [32]byte, ok bool) {
	rand.Read(salt[:])
	commitment, ok = Commit(context, salt, value)
	return
}
