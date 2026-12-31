# Changelog

All packages have one version, that of the repository. `tealgo.sum` in your module names the one that you have.

## 0.1.0

The first version. It needs the compiler 0.9.0. Experimental, not audited.

- 16 packages for contracts, each with an example. They were in the repository of the compiler before. Programs keep their bytes, only the import path is new.
- Go helpers that make the proofs, in the package `cryptolab`.
- A wallet for payments with ML-DSA keys, with a command line and an Android app. `Wallet.Relay` pays an application and calls it once in the same group.
- Tests on a private node, and [mutants.sh](mutants.sh), which shows that they notice a missing check.
