// This public, unfunded caller can only relay one method of a specific app
// for one payer and one 32-byte value. The signature of the payment in front of
// the call authorizes the entire group.
//
//tealgo:lsig
package relay

import (
	"tealgo/lsig"
	"tealgo/tx"
)

const (
	served = Template[uint64]("APP")
	payer  = Template[bytes]("PAYER")
	method = Template[bytes]("METHOD")
	value  = Template[bytes]("VALUE")
)

//tealgo:sign appl
func Approve() bool {
	Assert(txn.Fee == 0)
	lsig.NoRekey()
	Assert(txn.OnCompletion == tx.ActionNoOp)
	Assert(global.GroupSize == 2 && txn.GroupIndex == 1 && txn.ApplicationID == served)
	Assert(Group(0).TypeEnum == tx.KindPayment && AddressBytes(Group(0).Sender) == payer)
	Assert(txn.NumAppArgs == 3 && txn.ApplicationArgs[0] == method)
	return Extract(txn.ApplicationArgs[2], 2, 32) == value
}
