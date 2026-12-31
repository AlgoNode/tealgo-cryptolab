package cryptolab

import (
	"encoding/binary"
	"math/bits"
)

// Sample takes the first acceptable big-endian lane. Zero bounds and
// exhaustion return (bound,false). Never reduce that sentinel modulo bound.
func Sample(draw [32]byte, bound uint64) (uint64, bool) {
	if bound != 0 {
		threshold := -bound % bound
		for i := 0; i < len(draw); i += 8 {
			if x := binary.BigEndian.Uint64(draw[i:]); x >= threshold {
				return x % bound, true
			}
		}
	}
	return bound, false
}

// Cumulative encodes 1..16 raw weights for sampler.Weighted.
func Cumulative(weights []uint64) ([]byte, bool) {
	if len(weights) < 1 || len(weights) > 16 {
		return nil, false
	}
	var total uint64
	var table []byte
	for _, weight := range weights {
		sum, carry := bits.Add64(total, weight, 0)
		if carry != 0 {
			return nil, false
		}
		total = sum
		table = binary.BigEndian.AppendUint64(table, total)
	}
	if total == 0 {
		return nil, false
	}
	return table, true
}

// SampleWeighted accepts raw weights. The sentinel len(weights) indicates
// invalid input or exhaustion. Individual weights may be zero.
func SampleWeighted(draw [32]byte, weights []uint64) (uint64, bool) {
	table, ok := Cumulative(weights)
	if ok {
		x, ok := Sample(draw, binary.BigEndian.Uint64(table[len(table)-8:]))
		if ok {
			for i := range weights {
				if x < binary.BigEndian.Uint64(table[8*i:]) {
					return uint64(i), true
				}
			}
		}
	}
	return uint64(len(weights)), false
}
