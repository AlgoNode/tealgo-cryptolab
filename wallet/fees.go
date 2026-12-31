package wallet

import "github.com/algorand/go-algorand-sdk/v2/types"

// poolFee accounts for the LogicSig surcharges that the SDK estimator omits on
// the pinned AVM 14 profile. It pools program and argument allowances
// separately, then rounds the combined surcharge up once. Input lengths are for
// the whole group.
func poolFee(count, programBytes, argBytes int) types.MicroAlgos {
	base := count * 1000
	extra := max(0, programBytes-base) + max(0, argBytes-base)
	return types.MicroAlgos(base + (extra+9)/10)
}

// RelayFee returns the fee of a payment that also pays for a call by a relay of
// relayBytes, for somebody who prepares the group without the wallet. A wallet
// program can include a three-byte salt, so there are two sizes for each mode.
// It returns false for a mode or a size that no wallet with one owner has.
func RelayFee(mode Mode, programBytes uint64, relayBytes int) (types.MicroAlgos, bool) {
	var base uint64
	var args int
	switch mode {
	case Pay44:
		base, args = 1389, 2420
	case Pay65:
		base, args = 2029, 3309
	case Hybrid:
		base, args = 2091, 3373
	default:
		return 0, false
	}
	if programBytes != base && programBytes != base+3 {
		return 0, false
	}
	return poolFee(2, int(programBytes)+relayBytes, args), true
}
