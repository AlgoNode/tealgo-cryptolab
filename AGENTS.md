# TealGo CryptoLab for coding agents

Hash-based and post-quantum packages for TealGo contracts, with Go helpers and a wallet. For the language read the [guide for agents](https://tealgo.dev/docs/agents/index.md) first.

**Experimental, and nobody has audited this code. field31, polynomial, reedsolomon, pqauth and hybrid need AVM 14, which no public network runs yet.** Say so in your answer when you use a package. The changelog of TealGo 0.9 does not cover it.

## Choose

1. Look into the [standard library](https://tealgo.dev/docs/stdlib/) first. Hashes and signature checks are in `tealgo/crypto`.
2. Find the package in the [README](README.md#packages). [packages.tsv](packages.tsv) has the examples, the Go counterpart and the test vectors of each.
3. Read its section in the [guide](docs/CRYPTOLAB.md), above all the limits: lengths, depth, and what the contract has to store.

## Use a package in a contract

Run `tealgo get github.com/AlgoNode/tealgo-cryptolab/<package>@v0.1.0` in the module of the contract, then import it by the same path without the version. The [README](README.md#use-a-package) has a complete example that builds.

- `import "tealgo/merkle"` is refused. These packages are not in the compiler.
- Commit `_tealgo` and `tealgo.sum`. Never edit them. Change your contract instead.
- Do not use `go get` for a contract package. It is right for the Go helpers and the wallet only.
- Build with `-avm 13` for MainNet and TestNet of today, and with `-avm 14` too. Compare the cost of each method in both manifests with 700. A Merkle proof of depth 12 costs 402 units on AVM 14 and 727 on AVM 13: [costs on AVM 13](docs/CRYPTOLAB.md#avm-13). Put `EnsureBudget` before the check where a call needs more.
- Take roots, public keys and counters from the state of the contract, never from an argument of the same call.
- The package checks the proof. Your contract checks the sender, the payment and that nothing is used twice.
- Values such as an owner key of a signature program are filled in at the build: `const Owner = Template[bytes]("OWNER")` and `tealgo build -D OWNER=0x…`. See [pay65.go](examples/testdata/pay65.go).
- Make proofs with the [Go helpers](docs/CRYPTOLAB.md#go-cryptolab-api), never with a second implementation of your own.

## Change this repository

- `./check.sh packages` needs no node, `./check.sh ledger` gets one.
- `go.work` joins the five Go modules here. No `go.mod` has a `replace` line.
- A new or changed function needs a test in `ledger/library_test.go`, its row in the guide and its broken copies in [mutants.sh](mutants.sh).
- A new package needs a line in the `ignore` block of `go.mod`, because the go command cannot build it, and one in `packages.tsv`.
- Keep the source of a format and of test vectors named.
- The payment programs keep their bytes, because the bytes are the address of a wallet.
