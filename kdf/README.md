# kdf

Reproduce SHA-256 HMAC and HKDF test vectors. All on-chain inputs are public.

**Experimental, not audited.** Get it with `tealgo get github.com/AlgoNode/tealgo-cryptolab/kdf@v0.1.0` and import it by that path.

- [Functions](../docs/CRYPTOLAB.md#kdf), [how it works and its limits](../docs/CRYPTOLAB.md#cl6--hmac-and-hkdf-interoperability)
- Examples: [derive](../examples/testdata/derive.go)
- Costs [measured on AVM 14](../docs/CRYPTOLAB.md#reproduce-the-measurements), and [on AVM 13](../docs/CRYPTOLAB.md#avm-13), which MainNet runs today
- Go counterpart: crypto/hmac,crypto/hkdf, [test vectors](../ledger/cryptolab_test.go)
- [Where the format comes from](../docs/CRYPTOLAB.md#coverage-and-sources)
