// The package reedsolomon with raw bytes. The examples take arrays of fixed length, so a
// wrong length never reaches the package there. Only for tests.
//
//tealgo:app
package checks

import "github.com/AlgoNode/tealgo-cryptolab/reedsolomon"

//tealgo:create
func Create() {}

//tealgo:method
func Encode(data bytes) bytes { return reedsolomon.Encode(data) }

//tealgo:method
func Recover(points bytes, index uint64) uint64 { return reedsolomon.Recover(points, index) }

//tealgo:clear
func Clear() bool { return true }
