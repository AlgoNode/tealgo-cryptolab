// Package field31 operates on canonical residues modulo the Mersenne prime
// 2^31-1. Two residues multiply without overflowing uint64.
// Experimental and not audited.
//
//tealgo:package
package field31

const P uint64 = 1<<31 - 1

func Add(a, b uint64) uint64 {
	Assert(a < P && b < P, "field element")
	return (a + b) % P
}

func Sub(a, b uint64) uint64 {
	Assert(a < P && b < P, "field element")
	return (a + P - b) % P
}

func Mul(a, b uint64) uint64 {
	Assert(a < P && b < P, "field element")
	return a * b % P
}

// Power returns 1 for the empty product, including 0^0.
func Power(a, n uint64) uint64 {
	Assert(a < P, "field element")
	if n == 0 {
		return 1
	}
	return Btoi(ModExp(Itob(a), Itob(n), Itob(P)))
}

func Inv(a uint64) uint64 {
	Assert(a > 0 && a < P, "noninvertible")
	return Btoi(ModExp(Itob(a), FromHex("7ffffffd"), Itob(P)))
}

func Div(a, b uint64) uint64 { return Mul(a, Inv(b)) }
