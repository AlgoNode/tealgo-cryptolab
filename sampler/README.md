# sampler

Choose a number or weighted index from an authenticated 32-byte draw. Fix weights before drawing.

**Experimental, not audited.** Get it with `tealgo get github.com/AlgoNode/tealgo-cryptolab/sampler@v0.1.0` and import it by that path.

- [Functions](../docs/CRYPTOLAB.md#sampler), [how it works and its limits](../docs/CRYPTOLAB.md#bounded-sampling)
- Examples: [sample](../examples/testdata/sample.go)
- Costs [measured on AVM 14](../docs/CRYPTOLAB.md#additional-avm-14-measurements), and [on AVM 13](../docs/CRYPTOLAB.md#avm-13), which MainNet runs today
- Go counterpart: [sampler.go](../sampler.go), [test vectors](../primitives_test.go)
- [Where the format comes from](../docs/CRYPTOLAB.md#coverage-and-sources)
