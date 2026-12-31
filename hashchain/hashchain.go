// Package hashchain verifies successive 32-byte SHA-256 openings, compatible
// with the linear lottery. The caller authenticates and updates the anchor.
// Experimental and not audited.
//
//tealgo:package
package hashchain

const MaxSteps uint64 = 16

func Advance(link bytes, steps uint64) bytes {
	Assert(len(link) == 32 && steps > 0 && steps <= MaxSteps, "chain input")
	x := link
	// One unit cheaper than range steps, which copies steps first.
	for i := 0; i < steps; i++ {
		x = Hash(sha256, x)
	}
	return x
}

func Verify(anchor, link bytes, steps uint64) bool {
	Assert(len(anchor) == 32, "anchor width")
	return Advance(link, steps) == anchor
}
