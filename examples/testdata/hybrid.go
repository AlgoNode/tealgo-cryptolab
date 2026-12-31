//tealgo:lsig
package wallet

import (
	"github.com/AlgoNode/tealgo-cryptolab/pqauth"
	"tealgo/lsig"
)

const owner = Template[bytes]("OWNER")
const edKey = Template[bytes]("EDKEY")

//tealgo:sign pay
func Approve(sig, edSig bytes) bool {
	lsig.NoRekey()
	lsig.NoClose()
	lsig.MaxFee(10_000)
	return pqauth.Hybrid(txn.TxID, sig, owner, edSig, edKey)
}
