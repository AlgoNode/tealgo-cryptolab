# hashchain

Verify a bounded advance from a stored checkpoint. The caller must persist the new checkpoint.

**Experimental, not audited.** Get it with `tealgo get github.com/AlgoNode/tealgo-cryptolab/hashchain@v0.1.0` and import it by that path.

- [Functions](../docs/CRYPTOLAB.md#hashchain), [how it works and its limits](../docs/CRYPTOLAB.md#linear-hash-chain-checkpoints)
- Examples: [checkpoint](../examples/testdata/checkpoint.go)
- Costs [measured on AVM 14](../docs/CRYPTOLAB.md#additional-avm-14-measurements), and [on AVM 13](../docs/CRYPTOLAB.md#avm-13), which MainNet runs today
- Go counterpart: [hashchain.go](../hashchain.go), [test vectors](../primitives_test.go)
- [Where the format comes from](../docs/CRYPTOLAB.md#coverage-and-sources)
