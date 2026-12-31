//tealgo:lsig
package wallet

import (
	"github.com/AlgoNode/tealgo-cryptolab/pqauth"
	"tealgo/lsig"
)

const owner = Template[bytes]("OWNER")

//tealgo:sign pay
func Approve(sig bytes) bool {
	lsig.NoRekey()
	lsig.NoClose()
	lsig.MaxFee(10_000)
	return pqauth.Pay65(txn.TxID, sig, owner)
}
