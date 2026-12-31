package wallet_test

import (
	"crypto/mldsa"
	"fmt"

	_ "github.com/AlgoNode/tealgo-cryptolab/internal/nofallback"
	"github.com/AlgoNode/tealgo-cryptolab/wallet"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// The example uses a synthetic network and ephemeral keys. Each owner would
// normally generate and keep their own key and exchange only public keys.
func ExampleWallet() {
	alice := checked(mldsa.GenerateKey(mldsa.MLDSA65()))
	bob := checked(mldsa.GenerateKey(mldsa.MLDSA65()))
	carol := checked(mldsa.GenerateKey(mldsa.MLDSA65()))
	network := types.Digest{1}
	recipient := types.Address{2}
	policy := wallet.Config{GenesisHash: network, Mode: wallet.Quorum, Threshold: 2, Owners: [][]byte{
		alice.PublicKey().Bytes(), bob.PublicKey().Bytes(), carol.PublicKey().Bytes(),
	}}
	coordinator := checked(wallet.New(policy))
	sp := types.SuggestedParams{GenesisHash: network[:], FirstRoundValid: 10, LastRoundValid: 100, MinFee: 1000}
	tx := checked(coordinator.Payment(recipient, 123456, nil, sp))
	request := checked(coordinator.Encode(tx))

	// Transfer request to each signer. Each has a trusted copy of policy.
	approve := func(key *mldsa.PrivateKey) wallet.Approval {
		offline := checked(wallet.New(policy))
		payment := checked(offline.Decode(request))
		if payment.Receiver != recipient || payment.Amount != 123456 || payment.Fee != offline.MinimumFee() ||
			payment.FirstValid != 10 || payment.LastValid != 100 || len(payment.Note) != 0 ||
			payment.Lease != ([32]byte{}) || payment.GenesisID != "" {
			panic("unexpected payment")
		}
		return checked(offline.Sign(payment, key))
	}
	a, c := approve(alice), approve(carol)
	// Transfer the two approvals back to the coordinator. No network I/O.
	signed := checked(coordinator.Assemble(tx, c, a))
	fmt.Println(len(signed) > 0)
	// Output: true
}

func checked[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
