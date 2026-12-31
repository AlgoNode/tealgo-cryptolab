// The package polynomial with raw bytes. The examples take arrays of fixed length, so a
// wrong length never reaches the package there. Only for tests.
//
//tealgo:app
package checks

import "github.com/AlgoNode/tealgo-cryptolab/polynomial"

//tealgo:create
func Create() {}

//tealgo:method
func Eval(coeff bytes, x uint64) uint64 { return polynomial.Eval(coeff, x) }

//tealgo:method
func Interpolate(points bytes, x uint64) uint64 { return polynomial.Interpolate(points, x) }

//tealgo:clear
func Clear() bool { return true }
