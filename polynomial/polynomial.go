// Package polynomial works over field31. Words are big-endian uint32.
// Experimental and not audited.
//
//tealgo:package
package polynomial

import "github.com/AlgoNode/tealgo-cryptolab/field31"

// Eval uses Horner's rule on 1 to 16 coefficients, highest power first.
func Eval(coeff bytes, x uint64) uint64 {
	Assert(x < field31.P && len(coeff) > 0 && len(coeff) <= 64 && len(coeff)%4 == 0, "polynomial input")
	y := 0
	for i := 0; i < len(coeff); i += 4 {
		a := ExtractUint32(coeff, i)
		Assert(a < field31.P, "coefficient")
		y = (y*x + a) % field31.P
	}
	return y
}

// Interpolate evaluates the unique polynomial of degree < n through
// 1 to 4 distinct (x,y) pairs. A repeated x makes Inv reject.
func Interpolate(points bytes, x uint64) uint64 {
	n := len(points)
	Assert(x < field31.P && n > 0 && n <= 32 && n%8 == 0, "point input")
	num := 0
	den := 1
	for i := 0; i < n; i += 8 {
		xi := ExtractUint32(points, i)
		a := ExtractUint32(points, i+4)
		Assert(xi < field31.P && a < field31.P, "point")
		b := 1
		for j := 0; j < n; j += 8 {
			if i != j {
				xj := ExtractUint32(points, j)
				Assert(xj < field31.P, "coordinate")
				a = a * (x + field31.P - xj) % field31.P
				b = b * (xi + field31.P - xj) % field31.P
			}
		}
		// Accumulate fractions without inversion. Each sum of two products is below 2^63.
		num = (num*b + a*den) % field31.P
		den = den * b % field31.P
	}
	return field31.Div(num, den)
}
