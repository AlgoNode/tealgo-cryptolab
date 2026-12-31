// The package sampler with raw bytes. The examples take arrays of fixed length, so a
// wrong length never reaches the package there. Only for tests.
//
//tealgo:app
package checks

import "github.com/AlgoNode/tealgo-cryptolab/sampler"

//tealgo:create
func Create() {}

//tealgo:method
func Uniform(draw bytes, bound uint64) uint64 { return sampler.Uniform(draw, bound) }

//tealgo:method
func Weighted(draw, cumulative bytes) uint64 { return sampler.Weighted(draw, cumulative) }

//tealgo:clear
func Clear() bool { return true }
