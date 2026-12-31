// Package reedsolomon implements a systematic (8,4) erasure code over
// field31. Coordinates 1..4 are the data and 5..8 are parity symbols.
// Experimental and not audited.
//
//tealgo:package
package reedsolomon

import (
	"github.com/AlgoNode/tealgo-cryptolab/field31"
	"github.com/AlgoNode/tealgo-cryptolab/polynomial"
)

func pack(x uint64) bytes {
	return Extract(Itob(x%field31.P), 4, 4)
}

// Encode extends four big-endian uint32 residues using the Lagrange basis
// for coordinates 1..4. Use negative residues to avoid unsigned underflow.
func Encode(data bytes) bytes {
	Assert(len(data) == 16, "four symbols")
	a := ExtractUint32(data, 0)
	b := ExtractUint32(data, 4)
	c := ExtractUint32(data, 8)
	d := ExtractUint32(data, 12)
	Assert(a < field31.P && b < field31.P && c < field31.P && d < field31.P, "symbol")
	u := field31.P - a
	v := field31.P - c
	return data + pack(u+4*b+6*v+4*d) + pack(4*u+15*b+20*v+10*d) +
		pack(10*u+36*b+45*v+20*d) + pack(20*u+70*b+84*v+35*d)
}

// Recover evaluates one symbol from four distinct authenticated (index,
// value) pairs. The caller must know which symbols are missing.
func Recover(points bytes, index uint64) uint64 {
	Assert(len(points) == 32 && index >= 1 && index <= 8, "recovery input")
	for i := 0; i < 32; i += 8 {
		x := ExtractUint32(points, i)
		Assert(x >= 1 && x <= 8, "symbol index")
	}
	return polynomial.Interpolate(points, index)
}
