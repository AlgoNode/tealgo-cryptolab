# pqauth

Check ML-DSA payments and actions. Bind keys to authorized owners before accepting signatures.

**Experimental, not audited.** Get it with `tealgo get github.com/AlgoNode/tealgo-cryptolab/pqauth@v0.1.0` and import it by that path.

- [Functions](../docs/CRYPTOLAB.md#pqauth), [how it works and its limits](../docs/CRYPTOLAB.md#cl7--ml-dsa-authorization)
- Examples: [action](../examples/testdata/action.go), [pay44](../examples/testdata/pay44.go), [pay65](../examples/testdata/pay65.go), [hybrid](../examples/testdata/hybrid.go), [quorum](../examples/testdata/quorum.go)
- Costs [measured on AVM 14](../docs/CRYPTOLAB.md#reproduce-the-measurements), and [on AVM 13](../docs/CRYPTOLAB.md#avm-13), which MainNet runs today
- Go counterpart: [wallet/wallet.go](../wallet/wallet.go), [test vectors](../ledger/cryptolab_pay_test.go)
- [Where the format comes from](../docs/CRYPTOLAB.md#coverage-and-sources)
