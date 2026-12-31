# TealGo CryptoLab on AVM 14

**MainNet and TestNet run AVM 13 today.** Eleven of the packages build for it too, at a [higher cost](#avm-13). The other five need AVM 14. Figures on this page without a version are for AVM 14.

**Experimental and unaudited.** These 16 on-chain packages are outside the [TealGo 0.9 standard library](https://tealgo.dev/docs/stdlib/), and the compiler does not have them. Each is one folder of this repository. Their APIs and behavior can change. They have no production approval.

## Package index

- **Trees and commitments** · [commitment](#commitment) · [merkle](#merkle) · [sortedset](#sortedset) · [transparency](#transparency)
- **Draws and sampling** · [chaintree](#chaintree) · [hashchain](#hashchain) · [ivrf](#ivrf) · [lottery](#lottery) · [sampler](#sampler)
- **Keys and signatures** · [hashsig](#hashsig) · [hybrid](#hybrid) · [kdf](#kdf) · [pqauth](#pqauth)
- **Arithmetic and recovery** · [field31](#field31) · [polynomial](#polynomial) · [reedsolomon](#reedsolomon)

[Use a package](#use-a-package) · [Go API](#go-cryptolab-api) · [Where a package lives](#where-a-package-lives) · [Internal key checks](#internal-key-checks) · [Measured costs](#reproduce-the-measurements) · [Costs on AVM 13](#avm-13) · [Additional measurements](#additional-avm-14-measurements) · [Standard library](https://tealgo.dev/docs/stdlib/#package-index)

Choose an import below. Keep trusted roots, keys and counters in your application. A successful check alone cannot establish who supplied an input. [Examples and test vectors](#coverage-and-sources) explain the assumptions.

## Use a package

Build locally. The [golden playground](https://tealgo.dev/playground/) has no access to the files in your module.

For example, to check a Merkle proof, run these commands in a new directory. Leave the first line out if the directory has a `go.mod`. The second one copies the package, its license and the packages that it needs, and [writes down the version and a digest](https://tealgo.dev/docs/build/#packages-of-other-repositories).

```sh
echo 'module example.com/shop' >go.mod
tealgo get github.com/AlgoNode/tealgo-cryptolab/merkle
```

Save this as `members.go`.

```go
//tealgo:app
package members

import "github.com/AlgoNode/tealgo-cryptolab/merkle"

//tealgo:readonly
func Has(root [32]byte, index uint64, value, path bytes) bool {
	return merkle.Verify(Encode(root), 8, index, value, path)
}

//tealgo:clear
func Clear() bool { return true }
```

```sh
tealgo build -avm 13 -o out members.go
```

A call costs at most 530 units on AVM 13 and 372 on AVM 14. With the depth 12, 16 or 20 it is 734, 937 or 1,119 on AVM 13, more than the 700 of one call. Then write `EnsureBudget(1_200, GroupCredit)` before the check, and the caller pays one more minimum fee. That needs `//tealgo:method` in place of `readonly`. [Costs of other packages](#avm-13).

The caller supplies the root in this example. For authorization, compare against a trusted root stored by the application.

### Copy by hand

`tealgo get` needs access to this repository. If you have only a copy of its files, copy the packages that you need and import them by the path of your own module. Replace `example.com/shop` with the name from your `go.mod`.

Set `CRYPTOLAB` to the root of that copy. Keep the license with the source and note the version that it comes from.

```sh
go mod init example.com/shop
mkdir -p cryptolab
cp -r "$CRYPTOLAB/merkle" "$CRYPTOLAB/LICENSE" cryptolab/
```

In the contract above write `import "example.com/shop/cryptolab/merkle"`. The programs are the same bytes.

**Dependencies.** Copy each package you need into its own folder. Rewrite imports between CryptoLab packages to use your module path. Keep standard imports such as `tealgo/math`. For example, `sortedset` needs `merkle`:

```sh
cp -r "$CRYPTOLAB/sortedset" cryptolab/
sed -i.old 's#github.com/AlgoNode/tealgo-cryptolab/#example.com/shop/cryptolab/#' cryptolab/*/*.go
rm cryptolab/*/*.old
```

| Package | Also copy |
|---|---|
| chaintree, ivrf, sortedset | merkle |
| lottery | chaintree, merkle |
| polynomial | field31 |
| reedsolomon | field31, polynomial |

The other ten stand alone. The go command can build none of these packages, nor your contract. If your module has Go code too, hide both [from it](https://tealgo.dev/docs/language/#where-packages-are).

**Migrating a preview contract.** The preview had these packages in the compiler. An import such as `tealgo/merkle` is now refused. Run `tealgo get` for the package, import it by the new path, rebuild and rerun the signed tests. Check program sizes, costs and LogicSig addresses before using the rebuilt programs. The [Go helpers](#go-cryptolab-api) run off chain.

## Trees and commitments

### commitment

Bind a value to a context with a fresh secret salt. Keep the salt private until reveal.

Context and salt are 32 bytes each. The value is at most 1,024 bytes.

`import "github.com/AlgoNode/tealgo-cryptolab/commitment"` · [Example opening.go](../examples/testdata/opening.go) · [Details](#salted-commitments)

| TealGo signature | Purpose |
|---|---|
| `commitment.Digest(context, salt, value bytes) bytes` | Hash a context, salt and value. `commitment.Digest(context, salt, value)` |
| `commitment.Verify(expected, context, salt, value bytes) bool` | Check an opening against the committed digest. [Example](../examples/testdata/opening.go#L20) |

[↑ Package index](#package-index)

### merkle

Prove that a value belongs to an ordered Merkle tree. Pin the root and depth together.

Supply 8, 12, 16 or 20 siblings of 32 bytes each, starting at the leaf. On AVM 13 only depth 8 fits into the 700 units of [one call](#avm-13).

`import "github.com/AlgoNode/tealgo-cryptolab/merkle"` · [Example member.go](../examples/testdata/member.go) · [Details](#cl1--ordered-merkle-membership)

| TealGo signature | Purpose |
|---|---|
| `merkle.Leaf(value bytes) bytes` | Hash a raw value as a leaf. `merkle.Leaf(value)` |
| `merkle.Root(node bytes, index uint64, path bytes) bytes` | Rebuild a root from a digest and ordered siblings. `merkle.Root(node, index, path)` |
| `merkle.Verify(root bytes, depth, index uint64, value, path bytes) bool` | Check a raw value, index and sibling path against a trusted root. [Example](../examples/testdata/member.go#L18) |

[↑ Package index](#package-index)

### sortedset

Prove membership or absence under a root built from strictly increasing values.

`import "github.com/AlgoNode/tealgo-cryptolab/sortedset"` · [Example set.go](../examples/testdata/set.go) · [Details](#cl3--sorted-sets)

| TealGo signature | Purpose |
|---|---|
| `sortedset.Absent(root bytes, depth, index, value, left, right uint64, a, b bytes) bool` | Check absence using neighbors or an endpoint. [Example](../examples/testdata/set.go#L13) |
| `sortedset.Contains(root bytes, depth, index, value uint64, path bytes) bool` | Check membership at an index. [Example](../examples/testdata/set.go#L18) |
| `sortedset.Gap(root bytes, depth, index, value, left, right uint64, path bytes) bool` | Check an interior gap using one compact path. [Example](../examples/testdata/gap.go#L21) |

[↑ Package index](#package-index)

### transparency

Verify entries and updates to an append-only log. Store both the trusted size and root.

Use zero-based indices and at most 1,048,576 entries.

`import "github.com/AlgoNode/tealgo-cryptolab/transparency"` · [Example auditlog.go](../examples/testdata/auditlog.go) · [Details](#append-only-transparency-log)

| TealGo signature | Purpose |
|---|---|
| `transparency.Consistent(oldRoot, newRoot bytes, oldSize, newSize uint64, path bytes) bool` | Verify that the newer log extends the earlier log. [Example](../examples/testdata/auditlog.go#L32) |
| `transparency.Includes(root bytes, size, index uint64, entry, path bytes) bool` | Verify one entry at a zero-based index. [Example](../examples/testdata/auditlog.go#L21) |

[↑ Package index](#package-index)

## Draws and sampling

### chaintree

Authenticate a lottery link without replaying every missed draw. Slots start at one.

`import "github.com/AlgoNode/tealgo-cryptolab/chaintree"` · [Example draws.go](../examples/testdata/draws.go) · [Details](#cl4--lottery-with-independent-chains)

| TealGo signature | Purpose |
|---|---|
| `chaintree.Verify(root bytes, slot uint64, link, path bytes) bool` | Check the link and its path against the registered root. `chaintree.Verify(root, slot, link, path)` |

[↑ Package index](#package-index)

### hashchain

Verify a bounded advance from a stored checkpoint. The caller must persist the new checkpoint.

Supply 32-byte links and one to sixteen steps.

`import "github.com/AlgoNode/tealgo-cryptolab/hashchain"` · [Example checkpoint.go](../examples/testdata/checkpoint.go) · [Details](#linear-hash-chain-checkpoints)

| TealGo signature | Purpose |
|---|---|
| `hashchain.Advance(link bytes, steps uint64) bytes` | Hash a 32-byte link forward by one to sixteen steps. `hashchain.Advance(link, steps)` |
| `hashchain.Verify(anchor, link bytes, steps uint64) bool` | Compare the advanced link with the trusted anchor. [Example](../examples/testdata/checkpoint.go#L18) |

[↑ Package index](#package-index)

### ivrf

Open one slot in a table with 1,048,576 entries. Assign each slot to one message and role in advance.

Use a 48-byte public key, a 656-byte proof and a zero-based slot.

`import "github.com/AlgoNode/tealgo-cryptolab/ivrf"` · [Example table.go](../examples/testdata/table.go) · [Details](#cl2--indexed-merkle-table)

| TealGo signature | Purpose |
|---|---|
| `ivrf.Verify20(key bytes, slot uint64, message, proof bytes) bytes` | Authenticate the proof and return the message-bound output. A bad path rejects the call. [Example](../examples/testdata/table.go#L13) |

[↑ Package index](#package-index)

### lottery

Run a multi-player draw with a fixed schedule. Pick one opening scheme per application.

The denominator must be positive and the numerator cannot exceed it. Slots begin at one.

`import "github.com/AlgoNode/tealgo-cryptolab/lottery"` · [Example draws.go](../examples/testdata/draws.go) · [Details](#cl4--lottery-with-independent-chains)

| TealGo signature | Purpose |
|---|---|
| `lottery.Configure(firstRound, slots, num, den uint64)` | Set the first round, slot count and win probability once. [Example](../examples/testdata/draws.go#L12) |
| `lottery.Forfeit(slot uint64, proof [32]byte)` | Advance a linear checkpoint and surrender skipped draws. [Example](../examples/testdata/lottery.go#L25) |
| `lottery.Join(commitment [32]byte)` | Register the sender’s commitment during opt-in. [Example](../examples/testdata/draws.go#L16) |
| `lottery.Reveal(slot uint64, proof [32]byte) bool` | Consume a linear opening and report whether it won. [Example](../examples/testdata/lottery.go#L20) |
| `lottery.RevealTree(slot uint64, proof [32]byte, path bytes) bool` | Consume a tree opening and report whether it won. [Example](../examples/testdata/draws.go#L20) |
| `lottery.Wins(score, num, den uint64) bool` | Compare a 64-bit score against the probability fraction. `lottery.Wins(score, num, den)` |

[↑ Package index](#package-index)

### sampler

Choose a number or weighted index from an authenticated 32-byte draw. Fix weights before drawing.

Check the exhaustion sentinel. Use a positive bound or one to sixteen cumulative weights.

`import "github.com/AlgoNode/tealgo-cryptolab/sampler"` · [Example sample.go](../examples/testdata/sample.go) · [Details](#bounded-sampling)

| TealGo signature | Purpose |
|---|---|
| `sampler.Uniform(draw bytes, bound uint64) uint64` | Return a value below the bound, or the bound on exhaustion. [Example](../examples/testdata/sample.go#L10) |
| `sampler.Weighted(draw, cumulative bytes) uint64` | Read cumulative weights and return an index, or the entry count on exhaustion. [Example](../examples/testdata/sample.go#L14) |

[↑ Package index](#package-index)

## Keys and signatures

### hashsig

Verify single-tree LMS signatures. Signing keys must never reuse a leaf.

Use the H10/W4 parameter set and budget for the complete verification.

`import "github.com/AlgoNode/tealgo-cryptolab/hashsig"` · [Example lms.go](../examples/testdata/lms.go) · [Details](#cl8--stateful-hash-based-signatures)

| TealGo signature | Purpose |
|---|---|
| `hashsig.Steps10(pk, message, sig bytes) uint64` | Estimate chain hashes for budgeting only. [Example](../examples/testdata/lms.go#L15) |
| `hashsig.Verify10(pk, message, sig bytes) bool` | Check the signature encoding and ten-level path. [Example](../examples/testdata/lms.go#L17) |

[↑ Package index](#package-index)

### hybrid

Authorize an application action using a registered pair of keys. Enforce nonce freshness in the application.

`import "github.com/AlgoNode/tealgo-cryptolab/hybrid"` · [Example joint.go](../examples/testdata/joint.go) · [Details](#hybrid-application-authorization)

| TealGo signature | Purpose |
|---|---|
| `hybrid.Action65(pair bytes, nonce uint64, digest, sig, key, edSig, edKey bytes) bool` | Check both ML-DSA-65 and Ed25519 signatures on the same action. [Example](../examples/testdata/joint.go#L20) |

[↑ Package index](#package-index)

### kdf

Reproduce SHA-256 HMAC and HKDF test vectors. All on-chain inputs are public.

Expand requires a 32-byte key, at most 3,999 bytes of context and 1 to 128 output bytes.

`import "github.com/AlgoNode/tealgo-cryptolab/kdf"` · [Example derive.go](../examples/testdata/derive.go) · [Details](#cl6--hmac-and-hkdf-interoperability)

| TealGo signature | Purpose |
|---|---|
| `kdf.Expand(prk, info bytes, size uint64) bytes` | Expand a key with context into the requested bytes. `kdf.Expand(prk, info, size)` |
| `kdf.ExtractKey(salt, ikm bytes) bytes` | Extract the HKDF pseudorandom key. `kdf.ExtractKey(salt, ikm)` |
| `kdf.HKDF(salt, ikm, info bytes, size uint64) bytes` | Extract and expand in one call. [Example](../examples/testdata/derive.go#L19) |
| `kdf.HMAC(key, message bytes) bytes` | Compute a SHA-256 message authentication code. [Example](../examples/testdata/derive.go#L10) |

[↑ Package index](#package-index)

### pqauth

Check ML-DSA payments and actions. Bind keys to authorized owners before accepting signatures.

Check transaction fields separately. A quorum accepts one to three distinct signing owners.

`import "github.com/AlgoNode/tealgo-cryptolab/pqauth"` · [Example action.go](../examples/testdata/action.go) · [Details](#cl7--ml-dsa-authorization)

| TealGo signature | Purpose |
|---|---|
| `pqauth.Action65(appID, nonce uint64, digest, sig, key bytes) bool` | Check a signed application action bound to the app, sender and nonce. [Example](../examples/testdata/action.go#L21) |
| `pqauth.Hybrid(id, sig, key, edSig, edKey bytes) bool` | Require both ML-DSA-65 and Ed25519 for a payment. [Example](../examples/testdata/hybrid.go#L17) |
| `pqauth.Pay44(id, sig, key bytes) bool` | Check an ML-DSA-44 payment signature. [Example](../examples/testdata/pay44.go#L16) |
| `pqauth.Pay65(id, sig, key bytes) bool` | Check an ML-DSA-65 payment signature. [Example](../examples/testdata/pay65.go#L16) |
| `pqauth.Quorum65(id, owners bytes, m uint64, a, sa, b, sb, c, sc bytes) bool` | Check exactly m distinct owners, for m from one to three. The payment template has [its own copy](#cl7--ml-dsa-authorization). [Example](../examples/testdata/quorum.go#L17) |

[↑ Package index](#package-index)

## Arithmetic and recovery

### field31

Calculate with public residues from zero through 2³¹ − 2.

`import "github.com/AlgoNode/tealgo-cryptolab/field31"` · [Example algebra.go](../examples/testdata/algebra.go) · [Details](#cl5--small-public-arithmetic)

| TealGo signature | Purpose |
|---|---|
| `field31.Add(a, b uint64) uint64` | Add two residues. [Example](../examples/testdata/algebra.go#L14) |
| `field31.Div(a, b uint64) uint64` | Divide by a nonzero residue. [Example](../examples/testdata/algebra.go#L14) |
| `field31.Inv(a uint64) uint64` | Invert a nonzero residue. `field31.Inv(a)` |
| `field31.Mul(a, b uint64) uint64` | Multiply two residues. [Example](../examples/testdata/algebra.go#L14) |
| `field31.Power(a, n uint64) uint64` | Raise a residue to an integer power. [Example](../examples/testdata/algebra.go#L20) |
| `field31.Sub(a, b uint64) uint64` | Subtract the second residue from the first. [Example](../examples/testdata/algebra.go#L14) |

[↑ Package index](#package-index)

### polynomial

Evaluate polynomials over the same field. Encode words as big-endian unsigned 32-bit values.

Use one to sixteen coefficients or one to four distinct input points.

`import "github.com/AlgoNode/tealgo-cryptolab/polynomial"` · [Example algebra.go](../examples/testdata/algebra.go) · [Details](#cl5--small-public-arithmetic)

| TealGo signature | Purpose |
|---|---|
| `polynomial.Eval(coeff bytes, x uint64) uint64` | Evaluate the encoded coefficients at x. [Example](../examples/testdata/algebra.go#L24) |
| `polynomial.Interpolate(points bytes, x uint64) uint64` | Interpolate at x from distinct sample points. [Example](../examples/testdata/algebra.go#L29) |

[↑ Package index](#package-index)

### reedsolomon

Recover data from a systematic eight-symbol code. Authenticate four distinct symbols first.

`import "github.com/AlgoNode/tealgo-cryptolab/reedsolomon"` · [Example erasure.go](../examples/testdata/erasure.go) · [Details](#reedsolomon-erasure-recovery)

| TealGo signature | Purpose |
|---|---|
| `reedsolomon.Encode(data bytes) bytes` | Encode four input words into eight symbols. [Example](../examples/testdata/erasure.go#L10) |
| `reedsolomon.Recover(points bytes, index uint64) uint64` | Recover the requested symbol from four indexed points. [Example](../examples/testdata/erasure.go#L15) |

[↑ Package index](#package-index)

## Where a package lives

| Place | What is there | Promise |
|---|---|---|
| `tealgo/<package>` | The [standard library](https://tealgo.dev/docs/stdlib/), inside the compiler | Each change is in the changelog of TealGo |
| `tealgo.dev/x/<package>` | Curated packages: rewards, beacon, upgrade, claims and ratelimit. We tested them, nobody audited them | None of TealGo |
| `tealgo.dev/x/exp/<package>` | Experiments that are no cryptography, in the folder `exp` of the same repository | None, unaudited |
| CryptoLab, this page | Cryptography, the wallet and its app | None, unaudited |

The economics packages have moved from CryptoLab to `x/exp`: matching, netting, rewards, quota, contingent, reserves and fairshare. The studies of four-choice governance and of crowdfunding moved with them. Their source is in the repository [tealgo-x](https://github.com/AlgoNode/tealgo-x). The guides are public, starting with [fractional matching](https://tealgo.dev/docs/x/exp/matching/). An import of an old path such as `cryptolab/quota` fails with a text that names the new one. A copy that you already have in your module keeps working.

## Go CryptoLab API

Prepare proofs, sign actions and check results outside the AVM. Check each error or success flag before using a result. Methods such as `Tree.Path` operate on an instance returned by a constructor. See [Go proof examples](../tree_test.go) and [sampling vectors](../primitives_test.go).

[Usage](#coverage-and-sources)

| Go signature | Purpose |
|---|---|
| `Chains.Open(slot uint64) ([32]byte, [384]byte, bool)` | Get a link and its authentication path. [Example](../tree_test.go#L71) |
| `Chains.Root() [32]byte` | Return the chain tree root. [Example](../tree_test.go#L72) |
| `cryptolab.Advance(link [32]byte, steps uint64) ([32]byte, bool)` | Hash a link forward by one to sixteen steps. `cryptolab.Advance(link, steps)` |
| `cryptolab.Commit(context, salt [32]byte, value []byte) ([32]byte, bool)` | Compute a digest using a supplied salt. [Example](../primitives_test.go#L116) |
| `cryptolab.Cumulative(weights []uint64) ([]byte, bool)` | Encode raw weights as cumulative thresholds. [Example](../primitives_test.go#L87) |
| `cryptolab.EncodeRS31(data []byte) ([]byte, bool)` | Encode four source symbols as eight symbols. [Example](../primitives_test.go#L17) |
| `cryptolab.Eval31(coeff []byte, x uint64) (uint64, bool)` | Evaluate encoded coefficients in the 31-bit field. [Example](../polynomial_test.go#L23) |
| `cryptolab.HybridPair(ml *mldsa.PublicKey, ed ed25519.PublicKey) ([32]byte, error)` | Compute the identifier of an ML-DSA and Ed25519 key pair. [Example](../hybrid_test.go#L28) |
| `cryptolab.Interpolate31(points []byte, x uint64) (uint64, bool)` | Interpolate at a point in the field. [Example](../polynomial_test.go#L26) |
| `cryptolab.NewChains(seed [32]byte) *Chains` | Derive independent lottery chains from a seed. [Example](../tree_test.go#L69) |
| `cryptolab.NewCommitment(context [32]byte, value []byte) (commitment, salt [32]byte, ok bool)` | Generate a fresh salt and return it with the commitment. [Example](../primitives_test.go#L126) |
| `cryptolab.NewSet(values []uint64) (*Tree, error)` | Build a tree from strictly increasing integers. [Example](../tree_test.go#L63) |
| `cryptolab.NewTable(seed [32]byte) *Table` | Derive the indexed table from a seed. [Example](../tree_test.go#L15) |
| `cryptolab.NewTree(values [][]byte) (*Tree, error)` | Build an ordered tree from raw values. [Example](../tree_test.go#L52) |
| `cryptolab.RecoverRS31(points []byte, index uint64) (uint64, bool)` | Recover a symbol from four authenticated points. [Example](../primitives_test.go#L34) |
| `cryptolab.Sample(draw [32]byte, bound uint64) (uint64, bool)` | Draw a value below the supplied bound. [Example](../primitives_test.go#L83) |
| `cryptolab.SampleWeighted(draw [32]byte, weights []uint64) (uint64, bool)` | Choose an index from raw weights. [Example](../primitives_test.go#L91) |
| `cryptolab.Verify(root [32]byte, depth, index uint64, value, path []byte) bool` | Check a membership proof off chain. [Example](../tree_test.go#L58) |
| `cryptolab.Verify20(key [48]byte, slot uint64, message, proof []byte) ([32]byte, bool)` | Check a table opening and derive its output. [Example](../tree_test.go#L32) |
| `cryptolab.VerifyAbsent(root [32]byte, depth, index, value, left, right uint64, a, b []byte) bool` | Check a missing value using neighbors or an endpoint. `cryptolab.VerifyAbsent(root, depth, index, value, left, right, a, b)` |
| `cryptolab.VerifyChain(root [32]byte, slot uint64, x [32]byte, path []byte) bool` | Check a link and path against the root. [Example](../tree_test.go#L72) |
| `cryptolab.VerifyConsistency(oldRoot, newRoot [32]byte, oldSize, newSize uint64, path []byte) bool` | Check that one log snapshot extends another. [Example](../log_test.go#L50) |
| `cryptolab.VerifyGap(root [32]byte, depth, index, value, left, right uint64, path []byte) bool` | Check an interior gap proof. [Example](../tree_test.go#L107) |
| `cryptolab.VerifyInclusion(root [32]byte, size, index uint64, entry, path []byte) bool` | Check an entry and its path. [Example](../log_test.go#L56) |
| `cryptolab.VerifyLink(anchor, link [32]byte, steps uint64) bool` | Compare an opening to a checkpoint. [Example](../primitives_test.go#L70) |
| `cryptolab.VerifyLMS(pk, message, sig []byte) bool` | Verify the supported LMS signature format. `cryptolab.VerifyLMS(pk, message, sig)` |
| `HybridAction.Payload() []byte` | Encode the action that both parties sign. [Example](../hybrid_test.go#L66) |
| `HybridAction.Sign(ml *mldsa.PrivateKey, ed ed25519.PrivateKey) (mlSig, edSig []byte, err error)` | Create both signatures for the action. [Example](../hybrid_test.go#L62) |
| `HybridAction.Verify(ml *mldsa.PublicKey, ed ed25519.PublicKey, mlSig, edSig []byte) bool` | Verify both signatures against the registered pair. [Example](../hybrid_test.go#L63) |
| `Log.Append(entry []byte) error` | Add one entry to the log. [Example](../log_test.go#L12) |
| `Log.Consistency(oldSize uint64) ([]byte, error)` | Build a proof that extends an earlier size. [Example](../log_test.go#L49) |
| `Log.Inclusion(index uint64) ([]byte, error)` | Build a membership proof for one entry. [Example](../log_test.go#L55) |
| `Log.Root() ([32]byte, error)` | Compute the current log root. [Example](../log_test.go#L18) |
| `Log.Size() uint64` | Count the appended entries. [Example](../log_test.go#L40) |
| `Table.Open(slot uint64) ([656]byte, bool)` | Produce a proof for a table slot. [Example](../tree_test.go#L28) |
| `Table.PublicKey() [48]byte` | Return the table salt and root. [Example](../tree_test.go#L16) |
| `Tree.GapPath(index uint64) ([]byte, bool)` | Build a compact path for adjacent leaves. [Example](../tree_test.go#L105) |
| `Tree.Path(index uint64) ([]byte, bool)` | Build the sibling path at an index. [Example](../tree_test.go#L57) |
| `Tree.Root() [32]byte` | Return the tree’s root digest. [Example](../tree_test.go#L58) |

[↑ Package index](#package-index)

### Internal key checks

The Go package `internal/enrollment` checks key encodings for CryptoLab and its wallet. Go restricts this import to the CryptoLab tree. Application developers can use the [wallet SDK](../wallet/README.md#go-wallet-api) for key enrollment. These checks do not verify signatures.

| Go signature | Purpose |
|---|---|
| `enrollment.Ed25519(key ed25519.PublicKey) bool` | Require a canonical 32-byte point outside the small-order subgroup. `enrollment.Ed25519(c.Ed25519)` |
| `enrollment.MLDSAEncoding(raw []byte, size int) bool` | Require the expected length and reject all-zero bytes. The caller must also parse the public key. `enrollment.MLDSAEncoding(raw, params.PublicKeySize())` |

[↑ Package index](#package-index)

## Reproduce the measurements

Build the pinned development node as described in the [client guide](../README.md#tests).
Use Go 1.27 or newer.

```sh
mkdir -p out
tealgo build -o out/table -avm 14 examples/testdata/table.go
go test .
export TEALGO_ALGOD=/absolute/path/to/pinned/algod
go -C ledger test -v -count=1 -run '^Test(CryptoLab.*|Lottery)$' .
```

[Application tests](../ledger/cryptolab_test.go) simulate signed calls on a
private ledger and submit them. [Payment tests](../ledger/cryptolab_pay_test.go)
also test rejection one microAlgo below the listed fee. The ledger uses
[go-algorand ea4fb39](https://github.com/algorand/go-algorand/tree/ea4fb39a870de590de6a06064944d6fdb0a04f05).
The measurements include routing and decoding. They cover the inputs shown.
Use the target node to price your own program, arguments and group.

| Application | Successful case | Units consumed | Budget available | Fee paid in µAlgo |
|---|---|---:|---:|---:|
| CL1 | First leaf at depth 8 / 12 / 16 / 20 | 290 / 390 / 489 / 567 | 700 | 1,000 |
| CL1 | Last leaf at depth 8 / 12 / 16 / 20 | 298 / 402 / 505 / 587 | 700 | 1,000 |
| CL2 | Slots 0 / 337357 / 385375 / 1048575 | 609 / 619 / 622 / 629 | 700 | 1,000 |
| CL2 | Last slot, 4,012-byte message | 691 | 700 | 2,000 |
| CL3 | Membership / interior absence | 299 / 592 | 700 | 1,000 |
| CL3 | Below minimum / above maximum | 341 / 359 | 700 | 1,000 |
| CL3 | Compact gap, depth 8, index 0 / 127 | 504 / 595 | 700 | 1,000 |
| CL3 | Compact gap, depth 12, index 0 | 677 | 700 | 1,000 |
| CL3 | Compact gap across the root, depth 12 / 16 / 20 | 841 / 1,050 / 1,270 | 1,400 | 2,000 |
| CL4 | Join / reveal slot 8 / skip to 32 | 53 / 678 / 680 | 700 | 1,000 |
| CL5 | Add, subtract, multiply and divide together | 491 | 700 | 1,000 |
| CL5 | Power with maximum uint64 exponent | 868 | 1,400 | 2,000 |
| CL5 | 16 coefficients | 461 | 700 | 1,000 |
| CL5 | Interpolation through 1 / 2 / 3 / 4 points | 576 / 720 / 944 / 1,248 | 1,400 | 2,000 |
| CL6 | HMAC, 20 / 131 byte key | 106 / 119 | 700 | 1,000 |
| CL6 | HKDF, 1 / 42 / 64 / 128 bytes | 266 / 350 / 350 / 518 | 700 | 1,000 |
| CL6 | HKDF, 4,032-byte salt and input, 3,999-byte info, 128-byte output | 923 | 1,400 | 4,000 |
| CL7 | Record a signed action | 6,162 | 7,000 | 11,000 |
| CL8 | RFC 8554 A.2 top signature | 16,346 | 18,900 | 29,000 |

The example routes buy extra budget through inner calls paid from group fee
credit when needed. Large arguments can also increase the required fee without
adding opcode budget. Application fees in this table are amounts used in
successful transactions. Simulate your own group before setting its fee.

### AVM 13

The hash of two siblings costs 35 units on AVM 13 and 10 on AVM 14. So the same program can fit into one call on a private node with AVM 14 and fail on MainNet.

field31, polynomial, reedsolomon, pqauth and hybrid do not build for AVM 13, because they use instructions of AVM 14. The other eleven do. These calls were simulated under the rules of both versions, each with the same program and arguments and with budget to spare:

| Example | Call | AVM 13 | AVM 14 |
|---|---|---:|---:|
| member | first leaf, depth 8 | 515 | 290 |
| member | last leaf, depth 8 | 523 | 298 |
| member | first leaf, depth 12 | 715 | 390 |
| member | last leaf, depth 12 | 727 | 402 |
| member | first leaf, depth 16 | 914 | 489 |
| member | last leaf, depth 16 | 930 | 505 |
| member | first leaf, depth 20 | 1092 | 567 |
| member | last leaf, depth 20 | 1112 | 587 |
| set | in the set | 520 | 299 |
| set | not in the set | 1039 | 592 |
| gap | gap across the root, depth 8 | 1021 | 595 |
| gap | gap across the root, depth 12 | 1449 | 823 |
| gap | gap across the root, depth 16 | 1858 | 1032 |
| gap | gap across the root, depth 20 | 2278 | 1252 |
| table | last slot | 1180 | 629 |
| checkpoint | advance by 16 | 826 | 410 |
| sample | 16 weights | 595 | 599 |
| opening | 1,024 bytes | 123 | 114 |
| auditlog | last of 64 entries | 636 | 465 |
| derive | 128 bytes | 792 | 516 |
| lms | RFC 8554 A.2 | 29846 | 15878 |

By its manifest, `reveal` of [draws](../examples/testdata/draws.go) costs at most 1,219 on AVM 13 and 690 on AVM 14. The [lottery page](LOTTERY.md#measured-avm-14-costs) has the figures of the other draw.

**The examples buy budget only where AVM 14 needs it.** For AVM 13 build your contract with `-avm 13`, compare the cost of each method in `manifest.json` with 700, and put [`EnsureBudget`](https://tealgo.dev/docs/language/#opcode-budget) before the work where it is higher. Test it with `tealtest.StartAVM(t, 13)`.
### Broken copies

[TestLibrary](../ledger/library_test.go) calls each exported function on AVM 14 with raw bytes in
[test contracts](../testdata/library), because the examples take arrays of fixed
length. It compares the answers with Go. Refused inputs are valid in every other way, with
hashes and signatures that fit. [mutants.sh](../mutants.sh) then
breaks one function at a time in the sixteen packages and needs a complaint about that function
for each copy. It takes out every condition of an `Assert` and of a returned bool, and changes
bounds, domain tags, places in a proof, the order of two hashes and numbers of steps.

All 757 copies are noticed, in 730 seconds with three at a time on the busy test server. In 46 of them
a later check or an instruction still refuses the input, so only the text of the refusal
differs. The script prints them as "refused by another check". Of the 756 copies in the first
complete list, 218 had passed the ledger tests of the examples. More than half of these lack
one check.

The end of the two loops in _transparency_ at `last == 0` can be taken out without a change of any
result. It only saves cost. This shows that the tests notice these changes. It is no audit and
no proof.

## Additional AVM 14 measurements

The [ledger tests](../ledger/cryptolab_extra_test.go) exercise the
[Go vectors](../primitives_test.go) and interoperable proof formats.
The [joint action test](../ledger/cryptolab_pay_test.go) uses the
[hybrid signer](../hybrid.go) and fresh ledger identifiers.
Each byte count is the entire optimized approval program, including dispatch
and state handling. Fees are successful examples in µAlgo. Units are
consumed / available on the pinned ledger, including any budget calls.

| Example | Bytes | Input or operation | Units | Fee |
|---|---:|---|---:|---:|
| [erasure](../examples/testdata/erasure.go) | 593 | Encode four symbols | 167 / 700 | 1,000 |
| erasure | 593 | Recover a data symbol from four parity symbols | 1,350 / 1,400 | 2,000 |
| [checkpoint](../examples/testdata/checkpoint.go) | 198 | Advance by 1 or 16 | 110 or 410 / 700 | 1,000 |
| [sample](../examples/testdata/sample.go) | 297 | Uniform, first lane / fourth lane / exhausted | 72 / 123 / 130 of 700 | 1,000 |
| sample | 297 | 16 weights, select final index / exhausted | 599 or 602 / 700 | 1,000 |
| [joint](../examples/testdata/joint.go) | 329 | Record with both signatures | 7,964 / 8,400 | 13,000 |
| [auditlog](../examples/testdata/auditlog.go) | 830 | Include a singleton | 147 / 700 | 1,000 |
| auditlog | 830 | First / last of 2²⁰ entries, 1,024-byte entry | 1,351 or 1,251 / 1,400 | 2,000 |
| auditlog | 830 | Extend 63 to 64 | 611 / 700 | 1,000 |
| auditlog | 830 | Extend 16,383 to 16,384 | 1,234 / 1,400 | 2,000 |
| auditlog | 830 | Extend 2²⁰ − 1 to 2²⁰ | 1,689 / 2,100 | 3,000 |
| [opening](../examples/testdata/opening.go) | 215 | Reveal empty / 1,024-byte value | 98 or 114 / 700 | 1,000 |

### Coverage and sources

The earlier examples use the same build and measurement procedure. For each
row the CL sections give the costs, formats and source links. [Lottery](LOTTERY.md)
also has a standalone Go client and ledger tests. Payment LogicSig sizes and
costs appear separately under CL7.

| Packages | Example approval bytes | Off-chain counterpart |
|---|---|---|
| field31, polynomial | algebra 624 | Go math/big, Eval31 and Interpolate31 |
| merkle, sortedset | member 1,110, set 1,310, gap 534 | NewTree, NewSet and GapPath |
| hash-based lottery, chaintree | lottery 579, draws 1,463 | Fill and NewChains |
| kdf | derive 530 | Go crypto/hmac and crypto/hkdf |
| ivrf | table 1,121 | NewTable and Verify20 |
| pqauth | action 262 | Go crypto/mldsa and the payment wallet |
| hashsig | lms 894 | VerifyLMS |

This is the work that each package follows. **Ours** means that no note or
standard describes the format, so only this page and the tests do.

| Package | Source | What comes from it |
|---|---|---|
| merkle | [Crypto Notes 13](https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000013-pq-vrf/designs/d-hash/README.md#1-the-chain-tree) | Tags 4 and 5 for leaves and parents, order of the siblings |
| ivrf | [Crypto Notes 13](https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000013-pq-vrf/designs/d-hash/README.md#1-the-chain-tree) | The table with 2²⁰ slots, its key, proof and output |
| chaintree | [Crypto Notes 13](https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000013-pq-vrf/designs/d-hash/README.md#1-the-chain-tree) | Chains below a tree, tags 2 and 3. The size of 4,096 chains with 8 links is ours |
| hashchain | [Crypto Notes 13](https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000013-pq-vrf/designs/d-hash/README.md#1-the-chain-tree) | The single chain. Plain SHA-256 without tags is ours |
| lottery | [Crypto Notes 13](https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000013-pq-vrf/designs/d-hash/README.md#1-the-chain-tree) | The single chain. Schedule, odds and score are ours |
| sortedset | Ours, on top of merkle | Absence between two neighbors, the shared path of a gap |
| kdf | [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104), [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) | HMAC and HKDF with SHA-256 |
| hashsig | [RFC 8554](https://www.rfc-editor.org/rfc/rfc8554) | LMS and LM-OTS, one parameter set each |
| transparency | [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962#section-2.1) | Tree, inclusion and consistency proofs |
| pqauth, hybrid | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), background in [Crypto Notes 7](https://github.com/anthropics/crypto-notes/tree/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000007-verified-ml-dsa) | ML-DSA, which the AVM checks. The signed messages are ours |
| reedsolomon | [RFC 5510](https://www.rfc-editor.org/rfc/rfc5510) | The general model of erasure codes. Field and wire format are ours |
| field31, polynomial | Ours, textbook arithmetic | |
| sampler, commitment | Ours | |

The AVM supplies signature verification, SHA-256 and modular exponentiation.

## How the eight primitives work

- [CL1 · Merkle membership](#cl1--ordered-merkle-membership) and [CL2 · Indexed Merkle tables](#cl2--indexed-merkle-table)
- [CL3 · Sorted sets](#cl3--sorted-sets) and [CL4 · Independent lottery chains](#cl4--lottery-with-independent-chains)
- [CL5 · Small public arithmetic](#cl5--small-public-arithmetic) and [CL6 · HMAC and HKDF](#cl6--hmac-and-hkdf-interoperability)
- [CL7 · ML-DSA authorization](#cl7--ml-dsa-authorization) and [CL8 · Stateful hash-based signatures](#cl8--stateful-hash-based-signatures)

### CL1 · Ordered Merkle membership

[merkle](../merkle/merkle.go) uses SHA-256 with a four-byte big-endian
tag. A leaf hashes tag 4 followed by its value. A parent hashes tag 5 followed
by left and right digests. Concatenate 32-byte siblings from leaf to root.
Bit zero of the zero-based index gives the first direction, with zero meaning
the running digest goes on the left. The unrolled path accepts 8, 12, 16 or
20 levels. The trusted publisher fixes the root and depth together.

Use Go's _NewTree_, _Root_ and _Path_ to prepare inputs. On chain,
_merkle.Verify_ hashes the raw value. _merkle.Root_ starts from a digest.
Malformed widths or indices reject. A well-formed mismatch returns false.
The [member app](../examples/testdata/member.go) pins the height on
creation and takes 32-byte values. A proof says nothing about who chose the root.

### CL2 · Indexed Merkle table

[ivrf.Verify20](../ivrf/ivrf.go) implements the 2²⁰-slot table from
[Crypto Notes 13, d-hash](https://github.com/anthropics/crypto-notes/tree/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000013-pq-vrf/designs/d-hash).
[Go tests](../tree_test.go) reproduce the public key, proof digests
and outputs of two [Rust vectors](https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000013-pq-vrf/designs/d-hash/rust/tests/data/trees.txt).
All integers are big-endian. Tags and slot indices occupy four bytes.

1. Generate a fresh 32-byte seed with crypto/rand. _NewTable_ caches 64 MiB
   of nodes. Register _PublicKey_ (16-byte salt followed by the root) before
   any challenge. Keep the seed private.
2. Fix one permitted message and role per zero-based slot. _Open_ returns
   a 16-byte secret followed by 640 bytes of siblings. The leaf value is
   salt, index and secret. Invalid openings reject.
3. The [table app](../examples/testdata/table.go) returns SHA-256 of
   tag 6, key, index, four-byte integer 1, secret, eight-byte message length
   and message. The library allows at most 4,012 message bytes.

Anyone who sees the proof can compute the output for **every** message at
that slot. The example is a read-only verifier. A consumer must authenticate
the challenge and enforce one-time use, including across applications.
The short secret and finite schedule carry their own security assumptions.
This is unsuitable as a drop-in Algorand consensus VRF.

### CL3 · Sorted sets

[sortedset](../sortedset/sortedset.go) authenticates big-endian uint64 values.
Go's _NewSet_ checks strict order and a full power-of-two size. The publisher
must enforce both when accepting a root. _Contains_ checks membership.
_Absent_ requires a strict gap between consecutive authenticated indices i and
i+1. Below the minimum pass index zero and an empty left path. Above the maximum
pass the last index and an empty right path. The unused neighbor value is ignored.
The [example](../examples/testdata/set.go) fixes depth 8 and 256
entries. Go's _VerifyAbsent_ checks both the interior and boundary forms.
A maliciously unsorted root invalidates the absence guarantee.

#### Compact interior gaps

For consecutive leaves, Go's _GapPath(i)_ builds a single proof for
_sortedset.Gap_ and _VerifyGap_. Let k be the number of trailing one bits
in the left index i. At each of the first k levels, send the sibling of
the left branch followed by the sibling of the right branch. At their merge
the two branches authenticate each other. Send the remaining common siblings
once, bottom first. The proof has 32 × (depth + k − 1) bytes. At depth 8
it uses 224 bytes for siblings and 448 bytes across the root, compared
with 512 bytes for two separate paths. Use _Absent_ for either endpoint.

The [gap app](../examples/testdata/gap.go) pins depth on creation.
One base budget covers depth 8 and even left indices at depth 12. Supply
one additional minimum fee for odd indices at depth 12 and for depths 16
and 20. The Go tests cover all 255 adjacent pairs in a depth-8 set.

### CL4 · Lottery with independent chains

[chaintree](../chaintree/chaintree.go) authenticates 4,096 chains of eight
links each. This parameter choice supports 32,768 one-based slots. Generate
a fresh seed per enrollment. Go's _NewChains_ hashes tag 7, seed and four-byte
chain index to obtain each terminal. Hash tag 3 and the current link eight
times to obtain the chain head. Heads are already digests in the CL1 tree.
For slot s, _Open_ returns a 32-byte link and 384-byte path. The verifier
hashes the link 1 + ((s − 1) mod 8) times at index floor((s − 1) / 8).

The [draws app](../examples/testdata/draws.go) uses the existing
[lottery schedule, odds and score](LOTTERY.md). Join with the root. Expose
only _RevealTree_ for this scheme. Each player can skip directly to any
later scheduled slot. Wins and losses both advance that player's last slot.
Revealing a link exposes earlier links in its chain. The original 32-byte
lottery remains available for applications that prefer periodic checkpoints.

The seed round must precede FirstValid and fall inside the node's block
lookback. Tests set LastValid to FirstValid + 100. Registration closes in
advance, yet participants can still withhold openings and create multiple
accounts. There is no stake accounting, committee selection, seed generation
or payout here. This experiment relies on the chain's existing randomness.

### CL5 · Small public arithmetic

[field31](../field31/field31.go) implements Add, Sub, Mul, Power, Inv and
Div modulo 2³¹ − 1. Inputs must be canonical. Zero has no inverse and a
zero exponent returns one. [polynomial](../polynomial/polynomial.go) uses
big-endian four-byte words. Eval accepts 1–16 highest-first coefficients.
Interpolate takes 1–4 interleaved x,y pairs and rejects repeated coordinates.
The [algebra app](../examples/testdata/algebra.go) exercises both.
The contract combines Lagrange fractions and performs one final inversion.
The [Go reference](../polynomial.go) uses explicit powers for
_Eval31_ and Newton divided differences for _Interpolate31_. Both take the
same packed bytes as the app and return a success flag. This small field is for
public calculations. It provides no standalone cryptographic security.

### CL6 · HMAC and HKDF interoperability

[kdf](../kdf/kdf.go) implements HMAC-SHA-256 and HKDF-SHA-256.
ExtractKey takes salt then input key material. Expand takes a 32-byte PRK,
info and output length. HKDF combines them. The limits are 4,032 message or
input bytes, 3,999 info bytes and 1–128 output bytes. Transaction encoding
can lower these limits. The derive route is a regular ABI method because it
can buy one extra budget when salt length + input length + 4 × info length
exceeds 8,192. The multiplier covers four SHA-256 expansion blocks.
Tests check the [derive app](../examples/testdata/derive.go)
against Go's crypto/hmac and crypto/hkdf using inputs from
[RFC 4231](https://www.rfc-editor.org/rfc/rfc4231#section-4.2) and
[RFC 5869](https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1).
**All inputs are public.** Keep real authentication and derivation secrets off chain.

### CL7 · ML-DSA authorization

The [action app](../examples/testdata/action.go) pins SHA-256 of
the owner's ML-DSA-65 public key. It checks an increasing nonce starting at
zero and records a 32-byte digest. Sign with context _CryptoLab/action/v1_.
Concatenate genesis hash, app ID, sender address, nonce and digest in that
order. Use eight-byte big-endian integers and raw 32-byte hashes and address.
The caller of _Action65_ must supply the actual current app ID, authenticate
the key and increment the nonce atomically with the action. Define a canonical
action encoding before hashing it. Tests include replay and altered payloads.

#### Payment LogicSigs

The [CryptoLab Go wallet SDK](../wallet/README.md) compiles these templates,
checks offline approvals and assembles signed transactions. Start with the
[runnable 2-of-3 example](../wallet/example_test.go).
The [interactive wallet](../cmd/clwallet/README.md#interactive-wallet) tracks verified approvals and exchanges requests and signatures by animated QR.
The [Android companion](../mobile/android/README.md) signs on a separate offline device.

[pqauth](../pqauth/pqauth.go) uses native ML-DSA verification. Each wallet
signs the 32-byte TxID of a finalized payment with pure ML-DSA and ASCII context
_CryptoLab/pay/v1_. The hybrid also requires a bare Ed25519 signature on the
same ASCII bytes followed by the TxID. Each program rejects rekey, close and
fees above 10,000 µAlgo. Any payment destination or amount is allowed when
signed. Use distinct keys and inspect the whole group before signing. Replay
protection relies on transaction identity and validity rounds.

| Template | Program bytes | Total argument bytes | Units of 20,000 | Minimum tested fee in µAlgo |
|---|---:|---:|---:|---:|
| [pay44](../examples/testdata/pay44.go) | 1,389 | 2,420 | 3,743 | 1,181 |
| [pay65](../examples/testdata/pay65.go) | 2,032 | 3,309 | 5,893 | 1,335 |
| [hybrid](../examples/testdata/hybrid.go) | 2,091 | 3,373 | 7,624 | 1,347 |
| [quorum](../examples/testdata/quorum.go) 1 of 4 | 296 | 5,262 | 5,999 | 1,427 |
| quorum 2 of 4 | 300 | 10,524 | 11,942 | 1,953 |
| quorum 3 of 4 | 321 | 15,786 | 17,894 | 2,479 |

Build with public template values in hex, for example with OWNER_HEX holding
the raw 1,952-byte public key encoded without a prefix.

```sh
tealgo build -o out/pay65 -avm 14 -D "OWNER=0x$OWNER_HEX" examples/testdata/pay65.go
tealgo build -o out/quorum -avm 14 -D M=2 -D "OWNERS=0x$DIGESTS_HEX" examples/testdata/quorum.go
```

Pay44 takes a 1,312-byte OWNER. Hybrid takes a 1,952-byte OWNER and 32-byte
EDKEY. Supply the ML-DSA signature as the first argument and, for hybrid,
the Ed25519 signature second. The quorum template pins a concatenation of
SHA-256 digests of distinct ML-DSA-65 public keys in OWNERS. Set M between
1 and min(3, owner count). Supply exactly three argument pairs. Each active
pair is a one-byte zero-based index followed by the 1,952-byte key in one
argument and its 3,309-byte signature in the next. Pad unused trailing pairs
with empty arguments. The program checks distinct key digests. This is
on-chain multisignature verification. No distributed key generation or
threshold signing protocol is implemented. Verify the compiled address and
test the exact template before funding. Changing a template changes the address.

The template has its own copy of two functions of pqauth. A call of `pqauth.Quorum65`
does the same in six more bytes, since the optimizer drops a constant parameter only
for functions of the standard library, and so gives another address.

### CL8 · Stateful hash-based signatures

[hashsig.Verify10](../hashsig/hashsig.go) and Go's _VerifyLMS_ check one
[RFC 8554](https://www.rfc-editor.org/rfc/rfc8554) LMS_SHA256_M32_H10 signature
with LMOTS_SHA256_N32_W4. The key is 56 bytes, the signature 2,508 bytes and
the message at most 4,042 bytes. The [LMS app](../examples/testdata/lms.go)
pins the public key. Widths, type codes and out-of-range indices reject.
A well-formed mismatch returns false. The [test data](../ledger/testdata/lms.txt)
contains the top public key, subordinate key and top signature in hex from
[RFC 8554 Appendix F, Test Case 2](https://www.rfc-editor.org/rfc/rfc8554#appendix-F).
Only the single LMS signature over the subordinate key is verified.

Signing requires durable one-time index management across crashes and backups.
Never reuse an index. This verifier handles neither signing state nor an HSS
chain. Applications must bind messages to their purpose and enforce replay
rules.

The app calls _Steps10_ to count LM-OTS hashes from the digest and checksum.
It reserves 6,800 units plus 20 per step after the initial checksum pass.
_Verify10_ independently recomputes the signed digest. The count alone has
no authentication value. The RFC case fits below 20,000 units on this
application route. Other messages change the work, so the measurement
does not establish a general single-LogicSig bound.

## Further examples

- [Erasure recovery](#reedsolomon-erasure-recovery), [chain checkpoints](#linear-hash-chain-checkpoints) and [bounded sampling](#bounded-sampling)
- [Hybrid authorization](#hybrid-application-authorization), [transparency logs](#append-only-transparency-log) and [salted commitments](#salted-commitments)

### Reed–Solomon erasure recovery

[reedsolomon](../reedsolomon/reedsolomon.go) reuses CL5's field and
interpolation for a systematic (8,4) evaluation code. The [general erasure
coding model](https://www.rfc-editor.org/rfc/rfc5510) applies here. Our
prime field and wire format differ from that RFC's binary extension fields.

Encode four big-endian uint32 residues less than 2³¹ − 1. They give a
polynomial of degree at most three at coordinates 1 through 4. Append its
values at 5 through 8. The 16-byte input becomes 32 bytes. For example,
1, 8, 27, 64 gives 125, 216, 343, 512 as parity. Recover takes four
distinct (coordinate, residue) pairs in any order,
each pair encoded as two big-endian uint32s, and a requested index 1–8.
Authenticate the surviving symbols first. Recovery assumes known erasures
and cannot detect corrupt inputs. [EncodeRS31 and RecoverRS31](../reedsolomon.go)
check the AVM parity rows by interpolation. Tests cover all 70 subsets.

### Linear hash-chain checkpoints

[hashchain](../hashchain/hashchain.go) checks a 32-byte opening against
a trusted 32-byte anchor with 1–16 plain SHA-256 steps. This matches the
linear lottery's Fill function. CL4's independent chains use different
tags. [Advance and VerifyLink](../hashchain.go) use the same
distance in Go. The example accepts only the creator, enforces increasing
slots and replaces both slot and anchor after verification. A revealed
link exposes all its predecessors. The app supplies no draw or schedule.

### Bounded sampling

[sampler](../sampler/sampler.go) consumes a uniform 32-byte draw.
Fix the weights, randomness source and retry schedule before the draw.
The caller must authenticate that draw. Uniform reads four big-endian
uint64 lanes in order. With positive bound b, discard lanes below 2⁶⁴ mod b.
Reduce the first remaining lane modulo b. The accepted range has a length
divisible by b. If all lanes fail, return b. A draw with lanes 0, 5, 16, 19
and bound 10 yields 6.

[SampleWeighted](../sampler.go) takes 1–16 raw uint64 weights.
Use Cumulative to pack their running sums as big-endian uint64s for Weighted.
The table must be nondecreasing with a positive total that fits uint64.
The result is the zero-based index of the first end greater than the sample.
Weights 6, 0, 4 therefore select index 2 for sample 6. Exhaustion returns
the table count. Both Go sampling helpers return false on exhaustion.
**Never pay a sentinel or map it back into range.** Obtain a new independent
draw according to the precommitted retry rule.

### Hybrid application authorization

[hybrid.Action65](../hybrid/hybrid.go) requires both keys for a
stateful action. The existing CL7 payment templates keep their TxID format.
The registrar must authenticate each owner and call
[HybridPair](../hybrid.go) before creating the app. Stop on any
error. It applies the wallet's enrollment checks, including canonical
Ed25519 encoding and rejection of small-order points. The app stores only
the resulting digest. Existing registrations remain unchanged.

The digest is SHA-256 of the ML-DSA-65 public key (1,952 bytes) followed
inside the hash by the Ed25519 public key (32 bytes). Sign the concatenation of
genesis hash, app ID, transaction sender, nonce, registered pair digest and
action digest. IDs and nonces are big-endian uint64s. All other fields
occupy 32 bytes. The message is 144 bytes.

Use _CryptoLab/hybrid/v1_ as the ML-DSA context and prepend the same ASCII
string to the message for bare Ed25519. The Go 1.27 HybridAction helper
signs and verifies both. The [test vector](../hybrid_test.go)
pins the message, key digest and deterministic test signatures. Normal
signing uses Go's randomized ML-DSA signer. The app consumes the next
nonce and records the digest only after both checks. Bind every operation
parameter into that digest and ensure one nonce space per pair and app.

### Append-only transparency log

[transparency](../transparency/transparency.go) implements the
[RFC 6962 tree and proof rules](https://www.rfc-editor.org/rfc/rfc6962#section-2.1).
Hash a zero byte and the entry for a leaf, or a byte with value one and
two child digests for a node, using SHA-256. Concatenate proof hashes
bottom-up with no lengths or padding. The right edge can be incomplete.
Use a trusted checkpoint of 1–2²⁰ entries and a 32-byte root. Includes
takes a zero-based index, an entry up to 1,024 bytes and at most 20 hashes.
Consistent checks a prefix using at most 21 hashes. Equal sizes require
equal roots and an empty proof. Truncated paths can abort during extraction.
Reject a false result as well as a failed call.

[Log](../log.go) uses Go’s golang.org/x/mod/sumdb/tlog package to build and check
proofs independently. Append entries, save Size and Root, then request
Inclusion(index) or Consistency(previousSize). Copying a Log value creates
an independent snapshot. Appends to separate copies may run concurrently.
Synchronize readers and writers of the same instance. A pointer assignment
still shares that instance.

The app restricts checkpoint updates to its creator and requires strict
growth. It checks consistency
before writing state. A trusted initial root and external monitoring are
still needed. The largest test builds a perfect tree of repeated entries
by computing one subtree per height.

### Salted commitments

[commitment](../commitment/commitment.go) hashes the ASCII string
_CryptoLab/commit/v1_, a 32-byte context, a 32-byte salt, the value length
as a big-endian uint64 and the raw 0–1,024 byte value, in order, with
SHA-256. Derive the context from a unique protocol, network, participant
and round. [NewCommitment](../commitment.go) generates a fresh
secret salt. Publish only the context and digest until opening. Commit
recomputes the digest. The example allows one successful creator reveal.
A real application must enforce its own deadline and withholding policy.
