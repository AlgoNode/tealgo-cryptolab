// Package sampler maps a uniform 32-byte draw to a bounded value. Authenticate
// the draw and fix the bound or weights before the randomness is available.
// Experimental and not audited.
//
//tealgo:package
package sampler

// Uniform returns an integer in [0,bound), or bound on exhaustion. Discard
// the low remainder of the 64-bit range before reducing modulo bound.
func Uniform(draw bytes, bound uint64) uint64 {
	Assert(len(draw) == 32 && bound > 0, "sample input")
	threshold := (^bound + 1) % bound
	for i := 0; i < 32; i += 8 {
		x := ExtractUint64(draw, i)
		if x >= threshold {
			return x % bound
		}
	}
	return bound
}

// Weighted takes 1..16 nondecreasing cumulative uint64 weights. Return
// the first index above the sample, or the number of entries on exhaustion.
func Weighted(draw, cumulative bytes) uint64 {
	n := len(cumulative)
	Assert(n >= 8 && n <= 128 && n%8 == 0, "weight table")
	x := Uniform(draw, ExtractUint64(cumulative, n-8))
	previous := 0
	result := n / 8
	for i := 0; i < n; i += 8 {
		end := ExtractUint64(cumulative, i)
		Assert(end >= previous, "weights out of order")
		if previous <= x && x < end {
			result = i / 8
		}
		previous = end
	}
	return result
}
