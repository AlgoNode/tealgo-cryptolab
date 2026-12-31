//tealgo:app
package sample

import "github.com/AlgoNode/tealgo-cryptolab/sampler"

//tealgo:create
func Create() {}

//tealgo:readonly
func Uniform(draw [32]byte, bound uint64) uint64 { return sampler.Uniform(Encode(draw), bound) }

//tealgo:readonly
func Weighted(draw [32]byte, weights bytes) uint64 {
	return sampler.Weighted(Encode(draw), weights)
}

//tealgo:clear
func Clear() bool { return true }
