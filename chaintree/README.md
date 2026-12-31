# chaintree

Authenticate a lottery link without replaying every missed draw. Slots start at one.

**Experimental, not audited.** Get it with `tealgo get github.com/AlgoNode/tealgo-cryptolab/chaintree@v0.1.0` and import it by that path.

- [Functions](../docs/CRYPTOLAB.md#chaintree), [how it works and its limits](../docs/CRYPTOLAB.md#cl4--lottery-with-independent-chains)
- Examples: [draws](../examples/testdata/draws.go)
- Costs [measured on AVM 14](../docs/CRYPTOLAB.md#reproduce-the-measurements), and [on AVM 13](../docs/CRYPTOLAB.md#avm-13), which MainNet runs today
- Go counterpart: [tree.go](../tree.go), [test vectors](../tree_test.go)
- [Where the format comes from](../docs/CRYPTOLAB.md#coverage-and-sources)
