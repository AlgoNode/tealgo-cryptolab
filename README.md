# TealGo CryptoLab

Hash-based and post-quantum building blocks for [TealGo](https://tealgo.dev/) contracts on Algorand, with Go helpers and an offline wallet.

**Experimental, not audited.** Do not use it for real money. The changelog of TealGo 0.9 does not cover this repository. A package can change, and you get a change only if you ask for another version.

**Eleven packages build for AVM 13,** which MainNet and TestNet run today. They [cost more there](docs/CRYPTOLAB.md#avm-13), often more than the 700 units of one call. field31, polynomial, reedsolomon, pqauth and hybrid need AVM 14, which no public network runs yet.

## Packages

| Package | For |
|---|---|
| [merkle](merkle/README.md), [sortedset](sortedset/README.md) | Prove that a value is in a list, or that it is not |
| [transparency](transparency/README.md) | Prove that a log only grows |
| [commitment](commitment/README.md) | Fix a value now and show it later |
| [hashchain](hashchain/README.md), [chaintree](chaintree/README.md), [ivrf](ivrf/README.md) | Secrets that are shown one after another, and outputs that can be checked |
| [lottery](lottery/README.md), [sampler](sampler/README.md) | Draws, and fair choices from a random value |
| [pqauth](pqauth/README.md), [hybrid](hybrid/README.md), [hashsig](hashsig/README.md) | Signatures with ML-DSA, together with Ed25519, and with hashes only |
| [kdf](kdf/README.md) | HMAC and HKDF |
| [field31](field31/README.md), [polynomial](polynomial/README.md), [reedsolomon](reedsolomon/README.md) | Arithmetic in a small field, and recovery of lost data |

The [guide](docs/CRYPTOLAB.md) has every function, the formats, the limits, the sources and the measured costs. The [lottery](docs/LOTTERY.md) has a page of its own.

## Use a package

You need the [compiler](https://github.com/AlgoNode/tealgo) 0.9.0 or newer, git and access to this repository. Run these commands in a new directory. Leave the first line out if the directory has a `go.mod`.

```sh
echo 'module example.com/shop' >go.mod
tealgo get github.com/AlgoNode/tealgo-cryptolab/merkle@v0.1.0
```

Save this as `members.go`. The owner stores the root of a list of 256 members, and a member shows its place in it.

```go
//tealgo:app
package members

import "github.com/AlgoNode/tealgo-cryptolab/merkle"

var owner = Global[address]("owner")
var root = Global[bytes]("root")

//tealgo:create
func Create() { owner = txn.Sender }

//tealgo:method
func SetRoot(next [32]byte) {
	Assert(txn.Sender == owner, "only the owner")
	root = Encode(next)
}

//tealgo:readonly
func IsMember(index uint64, path bytes) bool {
	return merkle.Verify(root, 8, index, Encode(txn.Sender), path)
}

//tealgo:clear
func Clear() bool { return true }
```

```sh
tealgo build -avm 13 -o out members.go
```

- `tealgo get` copies the package, the packages that it needs and the license into the directory `_tealgo` and writes the version and a digest to `tealgo.sum`. Commit both. [All about it](https://tealgo.dev/docs/build/#packages-of-other-repositories).
- From a clone: `tealgo get -from github.com/AlgoNode/tealgo-cryptolab=DIRECTORY github.com/AlgoNode/tealgo-cryptolab/merkle@v0.1.0`. It reads the tags of the clone, not files without a commit.
- Each package has a [complete example](examples/testdata). It builds in your module as it is, once you have the packages that it imports. The four [signature programs](docs/CRYPTOLAB.md#payment-logicsigs) pay44, pay65, quorum and hybrid also need values such as the key of the owner, `-D OWNER=0x…`.
- A package does not know who calls it and where a root or key comes from. That is left to your contract.

## Go helpers and wallet

- The Go package `github.com/AlgoNode/tealgo-cryptolab` makes the proofs off chain: trees, chains, logs, openings. [Its functions](docs/CRYPTOLAB.md#go-cryptolab-api). It needs Go 1.25.
- The [wallet SDK](wallet/README.md), its [command line](cmd/clwallet/README.md) and the [Android app](mobile/android/README.md) sign payments with ML-DSA keys, also of several owners. They need Go 1.27 and work offline.

## Tests

You need Go 1.27. The tests take the compiler as a Go module in the version that [wallet/go.mod](wallet/go.mod) names.

```sh
export GOPRIVATE='github.com/AlgoNode/*'    # as long as you need a login for the repositories
./check.sh packages                         # no node
./check.sh ledger                           # on a private node, about 200 MB to download once
```

[mutants.sh](mutants.sh) breaks one function at a time and checks that the tests notice. It takes a few minutes for one package:

```sh
export TEALGO_ALGOD="$PWD/out/node/algod"
TMPDIR="$(mktemp -d)" ./mutants.sh merkle
```

[AGENTS.md](AGENTS.md) is for coding agents.

## License

[MIT](LICENSE). [LICENSES.tsv](LICENSES.tsv) names the license of every file and of each Go module that the programs and tests link.

Version 0.1.0. Checked with compiler 0.9.0 and language 0.9.
