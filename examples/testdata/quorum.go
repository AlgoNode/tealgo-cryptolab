//tealgo:lsig
package wallet

import (
	"github.com/AlgoNode/tealgo-cryptolab/pqauth"
	"tealgo/lsig"
)

const owners = Template[bytes]("OWNERS")
const required = Template[uint64]("M")

//tealgo:sign pay
func Approve(a, sa, b, sb, c, sc bytes) bool {
	lsig.NoRekey()
	lsig.NoClose()
	lsig.MaxFee(10_000)
	return quorum65(txn.TxID, owners, required, a, sa, b, sb, c, sc)
}

// The two functions below are owner and Quorum65 of pqauth, except that owner
// reads the owners from the template. As a parameter they would take six more
// bytes, and wallets that exist would have another address. TestQuorumTemplate
// in compiler compares both texts.

// owner checks a one-byte owner index and a raw ML-DSA-65 public key.
func owner(id, indexed, sig bytes) bytes {
	Assert(len(indexed) == 1953, "indexed key")
	i := ByteAt(indexed, 0)
	Assert(i < len(owners)/32, "owner index")
	key := Extract(indexed, 1, 1952)
	digest := Hash(sha256, key)
	Assert(Extract(owners, 32*i, 32) == digest && pqauth.Pay65(id, sig, key), "owner signature")
	return digest
}

// quorum65 accepts exactly m distinct owners, for 1 <= m <= 3. The table
// contains up to 128 concatenated key digests. Pad unused pairs with empty bytes.
func quorum65(id, table bytes, m uint64, a, sa, b, sb, c, sc bytes) bool {
	Assert(len(table)%32 == 0 && m >= 1 && m <= 3 && m <= len(table)/32, "quorum")
	one := owner(id, a, sa)
	if m == 1 {
		return len(b)+len(sb)+len(c)+len(sc) == 0
	}
	two := owner(id, b, sb)
	Assert(one != two, "duplicate owner")
	if m == 2 {
		return len(c)+len(sc) == 0
	}
	three := owner(id, c, sc)
	return three != one && three != two
}
