# reedsolomon

Recover data from a systematic eight-symbol code. Authenticate four distinct symbols first.

**Experimental, not audited.** Get it with `tealgo get github.com/AlgoNode/tealgo-cryptolab/reedsolomon@v0.1.0` and import it by that path.

- [Functions](../docs/CRYPTOLAB.md#reedsolomon), [how it works and its limits](../docs/CRYPTOLAB.md#reedsolomon-erasure-recovery)
- Examples: [erasure](../examples/testdata/erasure.go)
- Costs [measured on AVM 14](../docs/CRYPTOLAB.md#additional-avm-14-measurements), and [on AVM 13](../docs/CRYPTOLAB.md#avm-13), which MainNet runs today
- Go counterpart: [reedsolomon.go](../reedsolomon.go), [test vectors](../primitives_test.go)
- [Where the format comes from](../docs/CRYPTOLAB.md#coverage-and-sources)
