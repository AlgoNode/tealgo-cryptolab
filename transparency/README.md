# transparency

Verify entries and updates to an append-only log. Store both the trusted size and root.

**Experimental, not audited.** Get it with `tealgo get github.com/AlgoNode/tealgo-cryptolab/transparency@v0.1.0` and import it by that path.

- [Functions](../docs/CRYPTOLAB.md#transparency), [how it works and its limits](../docs/CRYPTOLAB.md#append-only-transparency-log)
- Examples: [auditlog](../examples/testdata/auditlog.go)
- Costs [measured on AVM 14](../docs/CRYPTOLAB.md#additional-avm-14-measurements), and [on AVM 13](../docs/CRYPTOLAB.md#avm-13), which MainNet runs today
- Go counterpart: [log.go](../log.go), [test vectors](../log_test.go)
- [Where the format comes from](../docs/CRYPTOLAB.md#coverage-and-sources)
