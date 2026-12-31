//tealgo:app
package algebra

import (
	"github.com/AlgoNode/tealgo-cryptolab/field31"
	"github.com/AlgoNode/tealgo-cryptolab/polynomial"
)

//tealgo:create
func Create() {}

//tealgo:readonly
func Arithmetic(a, b uint64) (uint64, uint64, uint64, uint64) {
	return field31.Add(a, b), field31.Sub(a, b), field31.Mul(a, b), field31.Div(a, b)
}

//tealgo:method
func Power(a, n uint64) uint64 {
	EnsureBudget(900, GroupCredit)
	return field31.Power(a, n)
}

//tealgo:readonly
func Eval(coeff bytes, x uint64) uint64 { return polynomial.Eval(coeff, x) }

//tealgo:method
func Interpolate(points bytes, x uint64) uint64 {
	EnsureBudget(1250, GroupCredit)
	return polynomial.Interpolate(points, x)
}

//tealgo:clear
func Clear() bool { return true }
