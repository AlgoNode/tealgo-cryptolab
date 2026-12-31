package cryptolab

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
)

// Fill writes the public commitment at position 0 and the secret openings
// at positions 1 through len(chain)-1. Use a fresh crypto/rand terminal for
// each enrollment and keep the backing array private.
func Fill(chain [][32]byte, terminal [32]byte) {
	for i := len(chain) - 1; i >= 0; i-- {
		chain[i] = terminal
		if i != 0 {
			terminal = sha256.Sum256(terminal[:])
		}
	}
}

// Draw contains the public inputs for a single slot of the TealGo package
// lottery, see docs/LOTTERY.md. Head is the registered
// commitment, even after later checkpoints. Round is FirstRound + Slot - 1.
type Draw struct {
	GenesisHash  [32]byte
	AppID        uint64
	Player, Head [32]byte
	Slot, Round  uint64
	Seed         [32]byte
}

// Score predicts Reveal's score. It does not authenticate the seed or proof.
func (d Draw) Score(proof [32]byte) uint64 {
	b := append([]byte("TealGo/lottery/v1"), d.GenesisHash[:]...)
	b = binary.BigEndian.AppendUint64(b, d.AppID)
	b = append(b, d.Player[:]...)
	b = append(b, d.Head[:]...)
	b = binary.BigEndian.AppendUint64(b, d.Slot)
	b = binary.BigEndian.AppendUint64(b, d.Round)
	b = append(b, d.Seed[:]...)
	digest := sha256.Sum256(append(b, proof[:]...))
	return binary.BigEndian.Uint64(digest[:])
}

// Wins returns false for invalid odds. The contract rejects such configurations.
func Wins(score, num, den uint64) bool {
	high, _ := bits.Mul64(score, den)
	return num <= den && high < num
}
