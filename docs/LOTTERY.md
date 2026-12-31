# A checkpointed lottery for AVM 14

See [CryptoLab CL4](CRYPTOLAB.md#cl4--lottery-with-independent-chains) for a 416-byte opening that can skip directly to a distant slot.

The experimental [CryptoLab lottery](CRYPTOLAB.md#lottery), [lottery.go](../lottery/lottery.go), lets each opted-in address check its own
draw against a scheduled Algorand block seed. The [example](../examples/testdata/lottery.go)
returns a boolean. Any number of players can win a slot, including none. There is
no prize pool, transfer or stake calculation.

This experimental design uses the plain SHA-256 chain from
[Crypto Notes 13, section 1](https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000013-pq-vrf/designs/d-hash/README.md#1-the-chain-tree).
Each slot has a predetermined link. The Spend-on-Win construction in section 3
uses a different schedule. The post-quantum motivation applies to the hash-based
opening. This application makes no post-quantum security claim about Algorand
signatures, the block seed or the protocol as a whole. It has not been audited.

## Use in a contract

[Get the lottery](CRYPTOLAB.md#use-a-package) with `tealgo get github.com/AlgoNode/tealgo-cryptolab/lottery` and import it by that path, or by `example.com/shop/cryptolab/lottery` after a [copy by hand](CRYPTOLAB.md#copy-by-hand) into `example.com/shop`. Reserve
`global=4,0 local=1,2` in addition to the application's other storage. The library
uses global integers `lot.first`, `lot.count`, `lot.num`, `lot.den` and per-account
keys `lot.head`, `lot.anchor` (bytes) and `lot.last` (integer). Keep these keys
exclusive to the library. One schedule per application.

| Call in the contract | When to call | Effect |
|---|---|---|
| `lottery.Configure(firstRound, slots, num, den)` | Creation | Fixes the first seed round, positive number of slots and common probability once |
| `lottery.Join(head)` | OptIn | Registers the sender's 32-byte commitment at position zero |
| `lottery.Reveal(slot, proof)` | NoOp | Verifies the opening, advances the sender and returns a bool |
| `lottery.Forfeit(slot, proof)` | NoOp | Advances through missed slots without reading their seeds or awarding a win |
| `lottery.Wins(score, num, den)` | Optional calculation | Compares a uint64 score against rational odds |

The ARC-4 methods in the example are `create`, `join`, `reveal` and `forfeit`.
All numbers are uint64. Both the commitment and each proof use `byte[32]` on
the wire. The 32 bytes exclude the slot, method selector, transaction and
signature. Invalid openings reject the call. A valid loss **succeeds and
returns false**. A caller awarding a prize must check the boolean.

### Example with two players

1. Create with `(1000, 40, 1, 3)` before round 984. Each player gets a one-in-three
   chance per slot. The contract accepts registrations through round 984.
2. Alice and Bob each make a private chain of 41 values and opt in with their
   own head. Each has a separate checkpoint. Clearing local state gives up
   that registration. Re-entry closes along with registration.
3. Alice reveals slot 1 after block 1000. Bob can go directly to slot 16 after
   block 1015. Bob's next opening at slot 17 takes one chain hash. Alice still
   has the checkpoint at 1.
4. To open slot 20 from checkpoint 1, Alice can first forfeit through 17 and
   then reveal 20. Both calls need proofs. She gives up slots 2 through 19.

The first seed round must exceed the creation round by more than
`lottery.Lead` (16). This is a registration buffer, without a guarantee of
beacon unpredictability. The seed round for slot i is `firstRound + i - 1`.
Send a reveal with **FirstValid later than the seed round**. On the pinned node,
`LastValid - MaxTxnLife - 1 <= seedRound` must also hold, subject to the
[early-chain bounds](https://github.com/algorand/go-algorand/blob/ea4fb39a870de590de6a06064944d6fdb0a04f05/data/transactions/logic/eval.go#L6689-L6706).
Using the longest possible transaction lifetime can exclude older seeds.
For example, FirstValid 1020 and LastValid 1120 cover seed round 1000 on
the test profile. Forfeit also requires a past round but needs no historical
block. A failed block read rolls back the checkpoint.

## Prepare proofs and predict the result

The [ordinary Go helper](../draw.go) imports as
`github.com/AlgoNode/tealgo-cryptolab`. Allocate `slots+1` entries of type
`[32]byte`, fill a fresh terminal value with `crypto/rand.Read`, then call
`cryptolab.Fill(chain, terminal)`. Keep the array and terminal private. Publish
only `chain[0]` during registration and `chain[i]` to open slot i.
For a local prediction, populate `cryptolab.Draw` from the ledger and the
original head, then call `cryptolab.Wins(draw.Score(chain[i]), num, den)`.
See the [signed test](../ledger/lottery_test.go) for full SDK calls.

The code uses `chain[i-1] = SHA256(chain[i])`. The app hashes the proof once
per position since the last accepted opening and compares with the stored
anchor. The maximum gap is `lottery.MaxGap` (16). Slots must increase and stay
within the configured count. A successful opening becomes the next anchor.
All earlier positions in that chain become public. Never reuse a terminal
or chain across enrollments.

The score is the first eight bytes, read as an unsigned big-endian integer,
of SHA-256 over these concatenated fields in order.

| Field | Bytes |
|---|---:|
| ASCII `TealGo/lottery/v1` | 17 |
| Network genesis hash | 32 |
| Application ID | 8 |
| Sender public key | 32 |
| Original registered head | 32 |
| Slot | 8 |
| Seed round | 8 |
| Ledger block seed at that round | 32 |
| Proof | 32 |

Integers use big-endian encoding. The anchor never enters the score. Different
paths to the same slot give the same result. The contract accepts
`0 <= num <= den` with `den > 0`. It tests the high 64 bits of
`score * den` against `num` using `mulw`. This implements the strict comparison
`score * den < num * 2^64`. For a uniform score, the winning probability is
`ceil(num * 2^64 / den) / 2^64`. Both 0 and 1 are exact.

The sender can withhold an opening or skip a draw. Different addresses can
belong to one person. Applications needing unique entrants, compulsory
participation, independent randomness or exactly one winner need additional
rules. The caller must also decide how to handle a lag longer than the block
window. Never send an unconfirmed opening while its seed is still undecided.

## Measured AVM 14 costs

The optimized example has 579 approval bytes and 4 clear bytes. Measurements
use the [pinned node](https://github.com/AlgoNode/tealgo/blob/main/m1/node.tsv) in ConsensusFuture on a private ledger.
Each simulation used a single signed transaction, the normal 700 units,
no extra budget and no unnamed resources. The test then submitted the call.

| Operation | Links checked | Units consumed |
|---|---:|---:|
| Create | 0 | 82 |
| Join | 0 | 53 |
| Reveal at slots 1, 17 or 30 | 1 | 209 |
| Reveal | 4 | 269 |
| Reveal | 8 | 349 |
| Reveal | 10 | 389 |
| Reveal | 16 | 509 |
| Forfeit | 16 | 433 |

**On AVM 13, which MainNet runs today, one call is not enough.** By the
manifest Reveal costs at most 943 units there and Forfeit 845, against 510 and
433 on AVM 14. Add another call to the group or use
[`EnsureBudget`](https://tealgo.dev/docs/language/#opcode-budget).

The 16-link bound leaves 191 units at the measured peak. Embedding the
library in a different router changes costs. Check the target node's cost
table before relying on these figures.

From a checkout with the pinned development node built as in
[the client guide](../README.md#tests), run the following. Choose a fresh output directory.

```sh
tealgo build -o out/lottery -avm 14 examples/testdata/lottery.go
go test .
export TEALGO_ALGOD=/absolute/path/to/pinned/algod
(cd ledger && go test -v -count=1 -run '^TestLottery$' .)
```

## Go lottery helpers

Build linear chains and reproduce a draw with the Go package `cryptolab`. Record the original commitment and the exact slot.

[Usage](#prepare-proofs-and-predict-the-result)

| Go signature | Purpose |
|---|---|
| `Draw.Score(proof [32]byte) uint64` | Calculate the draw score for a proof. `draw.Score(proof)` |
| `cryptolab.Fill(chain [][32]byte, terminal [32]byte)` | Fill the chain backwards from a secret terminal. [Example](../draw_test.go#L13) |
| `cryptolab.Wins(score, num, den uint64) bool` | Compare the score with the configured probability. [Example](../draw_test.go#L32) |
