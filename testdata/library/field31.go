// The package field31 with raw bytes. The examples take arrays of fixed length, so a
// wrong length never reaches the package there. Only for tests.
//
//tealgo:app
package checks

import "github.com/AlgoNode/tealgo-cryptolab/field31"

//tealgo:create
func Create() {}

//tealgo:method
func Add(a, b uint64) uint64 { return field31.Add(a, b) }

//tealgo:method
func Sub(a, b uint64) uint64 { return field31.Sub(a, b) }

//tealgo:method
func Mul(a, b uint64) uint64 { return field31.Mul(a, b) }

//tealgo:method
func Power(a, n uint64) uint64 { return field31.Power(a, n) }

//tealgo:method
func Inv(a uint64) uint64 { return field31.Inv(a) }

//tealgo:method
func Div(a, b uint64) uint64 { return field31.Div(a, b) }

//tealgo:clear
func Clear() bool { return true }
