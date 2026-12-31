# CryptoLab Go wallet SDK

Prepare, sign and assemble standalone ALGO payments for the experimental
[CryptoLab LogicSigs](../docs/CRYPTOLAB.md#payment-logicsigs). The SDK runs
offline. Only public keys enter the compiler. Signing keys stay with the
callers of Sign. The coordinator receives signatures and produces the bytes
for algod's SendRawTransaction.
For a command-line workflow with encrypted key files and QR exchange, use
the [wallet CLI](../cmd/clwallet/README.md).

A wallet can also pay an application and send [one call](#payment-with-a-relayed-call)
to it in the same group. All other groups are refused.

This module needs Go 1.27 or later for [crypto/mldsa](https://pkg.go.dev/crypto/mldsa).
It uses [Algorand's Go SDK](https://pkg.go.dev/github.com/algorand/go-algorand-sdk/v2)
for transaction IDs, MessagePack, escrow addresses and LogicSig assembly.
No node or external compiler is needed to run the [2-of-3 example](example_test.go).

```sh
go -C wallet test -run '^ExampleWallet$' -v .
go -C wallet doc -all .
```

## Use from another Go module

The wallet is a Go module of its own with the import path
_github.com/AlgoNode/tealgo-cryptolab/wallet_. It brings the compiler in the version
that it was tested with.

```sh
export GOPRIVATE='github.com/AlgoNode/*'    # as long as you need a login for the repositories
go get github.com/AlgoNode/tealgo-cryptolab/wallet@v0.1.0
```

Prepare the signing machine with the toolchain, vetted source and dependencies
before disconnecting it. Use _go mod vendor_ in the importing project after
adding the import to its source. Test the build with GOPROXY=off and -mod=vendor.

## Choose a policy

Construct wallet.Config from **trusted public data**. Set GenesisHash to the
network's 32-byte genesis hash. Owners holds raw ML-DSA public keys, in order.
Leave unused fields empty. The exported fields can be saved using encoding/json.

| Mode | Owners | Additional configuration | Required signatures |
|---|---|---|---|
| wallet.Pay44 | One ML-DSA-44 key | | ML-DSA-44 |
| wallet.Pay65 | One ML-DSA-65 key | | ML-DSA-65 |
| wallet.Hybrid | One ML-DSA-65 key | Ed25519 public key | Both keys |
| wallet.Quorum | 1–128 distinct ML-DSA-65 keys | Threshold M from 1 to min(3, N) | Any M distinct owners |

Use mldsa.GenerateKey with the selected parameters on each signing device.
Share only the result of _key.PublicKey().Bytes()_. For hybrid authorization
use a separately generated Ed25519 key. Protect and back up each private key
outside this SDK. The quorum verifies independent signatures on chain.
It does not implement a distributed signing protocol.

Call _wallet.New(config)_ on each device. Verify _Address()_ independently
and save the approved address, _Program()_ bytes, policy, source revision
and toolchain before funding. This is a LogicSig escrow. Changing the program
changes its address. Keep the original build available for future spending.
The genesis hash pins the network locally and is signed in each payment.
It is separate from the escrow address.

## Offline exchange

1. **Coordinator.** Obtain fresh types.SuggestedParams. Call
   _Payment(to, amount, note, params)_ with a types.Address and microAlgos,
   then _Encode(tx)_. Send the resulting canonical unsigned MessagePack to
   the signers. Keep the exact transaction for assembly.
2. **Each signer.** Load the approved config locally. Check the address against
   the saved address. Use _Decode(request)_ to validate one unsigned payment.
   Independently verify the recipient, amount, fee, genesis ID, validity rounds,
   note and any lease. Offline validation cannot check balances, expiry or
   current network support. Only after approval call _Sign(tx, signer)_.
   The signer implements crypto.Signer and must accept the relevant options.
3. **Return approvals.** Marshal the wallet.Approval with encoding/json or
   transfer it directly. It carries the TxID, owner index and signature.
   Hybrid assigns index 0 to ML-DSA and 1 to Ed25519. The coordinator can
   call _Verify(tx, approval)_ as each response arrives.
4. **Assemble.** Call _Assemble(tx, approvals...)_ with exactly _Required()_
   distinct approvals. Order is immaterial. The SDK verifies each response
   against the actual transaction, orders the arguments and emits a signed
   MessagePack transaction. Anyone holding enough approvals can broadcast
   that payment during its validity window. Changing a field requires fresh
   signatures.
5. **Online client.** Simulate the final transaction against the target node
   before submission. Send the bytes using _client.SendRawTransaction(raw).Do(ctx)_.
   Compare the returned ID with _crypto.GetTxID(tx)_ from Algorand's SDK and
   check confirmation. See the [private-ledger test](ledger/payment_test.go).

## Payment with a relayed call

A LogicSig wallet cannot call an application itself, since it signs only
payments. _Relay_ builds a group of a payment to the account of one
application and one call of that application with zero fee. A public
[relay LogicSig](testdata/relay.go) sends the call. It has no key and holds
nothing. The payment pays both fees.

_Relay_ takes no transaction. You give the network ID, the application ID, the
method, a number, a 32-byte value, the amount and the rounds. The wallet makes
the rest: the receiver, the genesis hash, the fee, the relay and the group ID.
So nobody can slip another payment, a rekey, a close-out or another call into
the group. Quorum wallets are not supported.

**Read _Summary()_ before you sign.** It shows the network, the amount, the
application, the fee, the rounds, the call and the payment ID. The wallet
does not know what the application does with the money. Check its program
and state first. A test shows [how to sign and assemble](relay_test.go).

## Limits and checks

The standalone methods reject grouped transactions, rekey, close-out, non-payment fields,
a zero recipient, notes over 1,024 bytes and validity windows wider than
1,000 rounds. A single signature covers the full payment. Each signer must
decide whether the payment is appropriate.

_MinimumFee()_ uses the [pinned AVM 14 profile](../docs/CRYPTOLAB.md#reproduce-the-measurements)
with a 1,000 µAlgo base fee. Payment considers the size of the fully signed
transaction under per-byte pricing. An explicit flat fee must cover the floor.
Every template caps the fee at 10,000 µAlgo. Some network conditions can make
the payment unavailable. The [ledger suite](ledger/payment_test.go) checks the
four templates, including a 3-of-128 quorum, on a disposable node.

```sh
go -C wallet test -race ./...
export TEALGO_ALGOD=/absolute/path/to/pinned/algod
go -C wallet/ledger test -v -count=1 .
```

These templates and the SDK are experimental and unaudited. The fixtures
use public test data. Never fund a fixture address.

## Go wallet API

Build and approve standalone ALGO payments with the Go SDK. Keep signing keys with their owners.

[Usage](#offline-exchange)

| Go signature | Purpose |
|---|---|
| `Wallet.Address() types.Address` | Return the payment address. [Example](wallet_test.go#L50) |
| `Wallet.Assemble(tx types.Transaction, approvals ...Approval) ([]byte, error)` | Validate the approvals and assemble the signed bytes. [Example](wallet_test.go#L88) |
| `Wallet.Check(tx types.Transaction) error` | Validate the transaction against wallet policy. `wallet.Check(tx)` |
| `Wallet.Decode(raw []byte) (types.Transaction, error)` | Decode and check a request before approval. [Example](wallet_test.go#L69) |
| `Wallet.Encode(tx types.Transaction) ([]byte, error)` | Serialize a checked unsigned request. [Example](wallet_test.go#L62) |
| `Wallet.MinimumFee() types.MicroAlgos` | Read the minimum fee for the chosen policy. [Example](example_test.go#L32) |
| `wallet.New(c Config) (*Wallet, error)` | Compile a wallet from its public configuration. [Example](wallet_test.go#L42) |
| `Wallet.Payment(to types.Address, amount uint64, note []byte, sp types.SuggestedParams) (types.Transaction, error)` | Build a payment from suggested parameters. [Example](wallet_test.go#L60) |
| `Wallet.Program() []byte` | Get a copy of the LogicSig program. [Example](wallet_test.go#L54) |
| `Wallet.Required() int` | Read the required approval count. `wallet.Required()` |
| `Wallet.Sign(tx types.Transaction, signer crypto.Signer) (Approval, error)` | Produce one signer’s approval. [Example](wallet_test.go#L73) |
| `Wallet.Verify(tx types.Transaction, a Approval) error` | Verify an approval for this exact payment. [Example](wallet_test.go#L79) |
| `wallet.RelayFee(mode Mode, programBytes uint64, relayBytes int) (types.MicroAlgos, bool)` | Price the group without the wallet, from the size of its program. False for an unknown size. [Example](relay_test.go#L77) |
| `wallet.RelayProgram(app uint64, payer types.Address, method string, value [32]byte) ([]byte, types.Address, error)` | Compile the relay LogicSig and get its address. [Example](relay_test.go#L27) |
| `Wallet.Mode() Mode` | Read the policy of the wallet. `w.Mode()` |
| `Wallet.Relay(c RelayedCall) (*Relayed, error)` | Build a payment to an application with one call of it. [Example](relay_test.go#L68) |
| `Relayed.Group() [2]types.Transaction` | Get copies of both transactions to compare them. [Example](relay_test.go#L91) |
| `Relayed.Summary() string` | Read what a signature allows. [Example](relay_test.go#L105) |
| `Relayed.PaymentID() string` | Get the payment ID to confirm. [Example](relay_test.go#L101) |
| `Relayed.Sign(signer crypto.Signer) (Approval, error)` | Sign the grouped payment with one registered key. [Example](relay_test.go#L109) |
| `Relayed.Verify(a Approval) error` | Check an approval for exactly this group. [Example](relay_test.go#L110) |
| `Relayed.Assemble(approvals ...Approval) ([]byte, error)` | Encode both signed transactions in order. [Example](relay_test.go#L115) |
