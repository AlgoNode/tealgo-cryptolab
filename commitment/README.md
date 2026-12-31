# commitment

Bind a value to a context with a fresh secret salt. Keep the salt private until reveal.

**Experimental, not audited.** Get it with `tealgo get github.com/AlgoNode/tealgo-cryptolab/commitment@v0.1.0` and import it by that path.

- [Functions](../docs/CRYPTOLAB.md#commitment), [how it works and its limits](../docs/CRYPTOLAB.md#salted-commitments)
- Examples: [opening](../examples/testdata/opening.go)
- Costs [measured on AVM 14](../docs/CRYPTOLAB.md#additional-avm-14-measurements), and [on AVM 13](../docs/CRYPTOLAB.md#avm-13), which MainNet runs today
- Go counterpart: [commitment.go](../commitment.go), [test vectors](../primitives_test.go)
- [Where the format comes from](../docs/CRYPTOLAB.md#coverage-and-sources)
