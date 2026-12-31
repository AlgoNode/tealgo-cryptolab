package cryptolab

import (
	"encoding/binary"
	"math/big"
)

// Prime31 is the modulus used by the TealGo field31 and polynomial packages.
const Prime31 uint64 = 1<<31 - 1

// Eval31 evaluates 1 to 16 highest-first big-endian uint32 coefficients.
// A false result indicates a malformed encoding or a noncanonical residue.
func Eval31(coeff []byte, x uint64) (uint64, bool) {
	if x >= Prime31 || len(coeff) == 0 || len(coeff) > 64 || len(coeff)%4 != 0 {
		return 0, false
	}
	var y uint64
	power := uint64(1)
	for end := len(coeff); end > 0; end -= 4 {
		a := uint64(binary.BigEndian.Uint32(coeff[end-4 : end]))
		if a >= Prime31 {
			return 0, false
		}
		y = (y + a*power) % Prime31
		power = power * x % Prime31
	}
	return y, true
}

// Interpolate31 evaluates 1 to 4 pairs of big-endian uint32 coordinates.
// Newton divided differences give an independent check of the contract's
// Lagrange evaluation. Repeated abscissae are invalid, even at a query point.
func Interpolate31(points []byte, x uint64) (uint64, bool) {
	if x >= Prime31 || len(points) == 0 || len(points) > 32 || len(points)%8 != 0 {
		return 0, false
	}
	var xs, d [4]uint64
	n := len(points) / 8
	for i := range n {
		xs[i] = uint64(binary.BigEndian.Uint32(points[i*8:]))
		d[i] = uint64(binary.BigEndian.Uint32(points[i*8+4:]))
		if xs[i] >= Prime31 || d[i] >= Prime31 {
			return 0, false
		}
	}
	modulus := big.NewInt(int64(Prime31))
	for width := 1; width < n; width++ {
		for i := n - 1; i >= width; i-- {
			delta := int64(xs[i]) - int64(xs[i-width])
			inverse := new(big.Int).ModInverse(big.NewInt(delta), modulus)
			if inverse == nil {
				return 0, false
			}
			d[i] = (d[i] + Prime31 - d[i-1]) * inverse.Uint64() % Prime31
		}
	}
	y := d[n-1]
	for i := n - 2; i >= 0; i-- {
		y = (d[i] + (x+Prime31-xs[i])*y) % Prime31
	}
	return y, true
}
