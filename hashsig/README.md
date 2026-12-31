# hashsig

Verify single-tree LMS signatures. Signing keys must never reuse a leaf.

**Experimental, not audited.** Get it with `tealgo get github.com/AlgoNode/tealgo-cryptolab/hashsig@v0.1.0` and import it by that path.

- [Functions](../docs/CRYPTOLAB.md#hashsig), [how it works and its limits](../docs/CRYPTOLAB.md#cl8--stateful-hash-based-signatures)
- Examples: [lms](../examples/testdata/lms.go)
- Costs [measured on AVM 14](../docs/CRYPTOLAB.md#reproduce-the-measurements), and [on AVM 13](../docs/CRYPTOLAB.md#avm-13), which MainNet runs today
- Go counterpart: [lms.go](../lms.go), [test vectors](../ledger/testdata/lms.txt)
- [Where the format comes from](../docs/CRYPTOLAB.md#coverage-and-sources)
