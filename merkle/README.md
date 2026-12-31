# merkle

Prove that a value belongs to an ordered Merkle tree. Pin the root and depth together.

**Experimental, not audited.** Get it with `tealgo get github.com/AlgoNode/tealgo-cryptolab/merkle@v0.1.0` and import it by that path.

- [Functions](../docs/CRYPTOLAB.md#merkle), [how it works and its limits](../docs/CRYPTOLAB.md#cl1--ordered-merkle-membership)
- Examples: [member](../examples/testdata/member.go)
- Costs [measured on AVM 14](../docs/CRYPTOLAB.md#reproduce-the-measurements), and [on AVM 13](../docs/CRYPTOLAB.md#avm-13), which MainNet runs today
- Go counterpart: [tree.go](../tree.go), [test vectors](../tree_test.go)
- [Where the format comes from](../docs/CRYPTOLAB.md#coverage-and-sources)
