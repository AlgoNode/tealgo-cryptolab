//tealgo:app
package table

import "github.com/AlgoNode/tealgo-cryptolab/ivrf"

var key = Global[bytes]("key")

//tealgo:create
func Create(pk [48]byte) { key = Encode(pk) }

//tealgo:readonly
func Verify(slot uint64, message bytes, proof [656]byte) bytes {
	return ivrf.Verify20(key, slot, message, Encode(proof))
}

//tealgo:clear
func Clear() bool { return true }
