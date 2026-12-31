# ivrf

Open one slot in a table with 1,048,576 entries. Assign each slot to one message and role in advance.

**Experimental, not audited.** Get it with `tealgo get github.com/AlgoNode/tealgo-cryptolab/ivrf@v0.1.0` and import it by that path.

- [Functions](../docs/CRYPTOLAB.md#ivrf), [how it works and its limits](../docs/CRYPTOLAB.md#cl2--indexed-merkle-table)
- Examples: [table](../examples/testdata/table.go)
- Costs [measured on AVM 14](../docs/CRYPTOLAB.md#reproduce-the-measurements), and [on AVM 13](../docs/CRYPTOLAB.md#avm-13), which MainNet runs today
- Go counterpart: [tree.go](../tree.go), [test vectors](../tree_test.go)
- [Where the format comes from](../docs/CRYPTOLAB.md#coverage-and-sources)
