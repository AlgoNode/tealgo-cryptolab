# CryptoLab offline wallet CLI

`clwallet` creates encrypted signing keys and prepares standalone ALGO payments
for the experimental [AVM 14 LogicSigs](../../docs/CRYPTOLAB.md#payment-logicsigs).
It uses the [Go wallet SDK](../../wallet/README.md) and runs offline.
Each payment produces one signed MessagePack transaction. Pledges to a CL15
campaign have a command of their own, `clpledge`, which is not published yet and uses the same keys and
policies. `address -details` shows the values that a campaign needs from you.
Submission is a separate operation. Use synthetic funds on a private ledger.

## Build and test

From the checkout root with Go 1.27 or later, build the binary before moving
it to the offline devices. The examples below assume it is on your PATH.

```sh
go -C cmd/clwallet build -o "$PWD/clwallet" .
./clwallet -h
go -C cmd/clwallet test -count=1 ./...
TEALGO_ALGOD="$PWD/out/node/algod" go -C cmd/clwallet test -count=1 -v ./...
```

The last command needs the pinned node, which `./check.sh ledger` gets. The test
starts a disposable private ledger, runs the same CLI workflow and submits
the assembled payments there. The CLI itself has no broadcast command.

## Interactive wallet

For a separate phone signer, see the [Android companion](../../mobile/android/README.md).
Use `clwallet qr-import -type public -camera 0 -out phone.pub` to scan its public key before policy creation.

After [creating a trusted wallet policy](#set-up-a-2-of-3-wallet), use the
same binary on each offline device. Keep the signing keys on their respective
devices. FFmpeg is optional for file exchange and QR display.

```sh
# Coordinator
clwallet tui -wallet wallet.json

# Alice's signer
clwallet tui -wallet wallet.json -key alice.age -camera 0

# Resume a payment and optionally import existing approvals
clwallet tui -wallet wallet.json -request payment.msgpack alice.json carol.json
```

Use a UTF-8 color terminal at least 80 columns by 24 rows. For full QR frames,
allow 101 columns by 55 rows or more. The screen reports the size it needs.
Zoom out if necessary. Keep the whole white border visible.

### Exchange a payment

1. **Coordinator.** Press **N** to enter a recipient, amount in microAlgos,
   fresh validity rounds, optional genesis ID, fee and public note. Leave
   the fee blank for the SDK minimum. **O** opens an existing request.
   Review the payment and press **R** to play its QR frames.
2. **Signer.** From the home screen press **C** to scan the request. The
   camera stops after the last distinct frame. Review all payment fields
   with **PgUp** and **PgDn**. Compare the recipient, amount, fee, network
   and rounds against independent records. Press **S**, enter the complete
   reviewed transaction ID and unlock the local key at the masked prompt.
   Press **Enter** on the highlighted owner to show the approval as QR.
3. **Coordinator.** Press **Esc** to leave playback. With the payment open,
   **C** scans one approval. Repeat for each owner or use **I** to import
   an approval file. The owner list shows the zero-based index, algorithm,
   first eight bytes of the SHA-256 public key digest and approval status.
   Only verified, distinct owners count. The first M verified owners are
   selected automatically. Use **↑** and **↓** to move and **Space** to
   deselect an owner before selecting a replacement.
4. **Assembly.** When the selection is ready, press **A**. This verifies
   the exact set and saves `signed.txn`. Press **T** to display the signed
   transaction. On a device with the same request open, **V** scans it and
   checks the signatures, LogicSig and transaction ID before saving.

| Context | Controls |
|---|---|
| Playback | Space pauses or resumes, ← and → step, + and − adjust speed from 250 ms to 2 s per frame |
| Public keys | P shows the current owner's public key. U scans a key and identifies a matching owner without changing policy |
| Signing | K chooses a different encrypted key and starts a fresh confirmation |
| Navigation | Esc cancels the current prompt, camera or playback. X closes a payment. Q quits |

### Camera and session files

Install [FFmpeg](https://ffmpeg.org/ffmpeg-devices.html) on the camera
device and make it available on PATH. The default `-camera 0` selects
`/dev/video0` on Linux or AVFoundation video input 0 on macOS. Camera access
starts only on a scan command. Hold the code steady and follow the frame
counter. Multiple passes can fill gaps. Press Esc to discard a partial
transfer and restart. Capture stops after two minutes. Video stays in memory.
The CLI's PNG and scanner-text commands work with the same CLW1 frames.

The default session directory is `clwallet-sessions/<TxID>/`. Use `-dir`
to choose a private location. It contains `request.msgpack`, individual
`owner-NNN.json` approvals and, after assembly or signed import, `signed.txn`.
Open the saved request to resume. Each stored approval and signed transaction
is verified again. Before assembly, reopening selects the first M verified
owners in index order. After assembly the signed set is fixed. Existing files
are preserved. Use a fresh directory to assemble another set.

Protect the session directory. The request, signatures and signed transaction
are transferable and stored in plaintext. Keep the directory out of version
control and shared storage. Anyone who obtains a complete set can submit
that payment during the validity window.

## Set up a 2-of-3 wallet

On **each owner's separate offline device**, create one key. Alice runs the
following commands. Bob and Carol use their own filenames and passphrases.
Each owner keeps the encrypted file and sends only the public key.

```sh
clwallet keygen -kind mldsa65 -out alice.age
clwallet qr-export -type public -in alice.age.pub -out alice-frames
```

On the coordinator and each signing device, collect the three public keys.
Use local copies or scan the frames. Verify each owner's key independently.
Set `GENESIS_HASH` to the trusted base64 encoding of the network's 32-byte
genesis hash. Use the same ordered public keys everywhere.

```sh
clwallet qr-import -type public -out alice.pub alice-frames/*.png
clwallet qr-import -type public -out bob.pub bob-frames/*.png
clwallet qr-import -type public -out carol.pub carol-frames/*.png
clwallet policy -mode quorum -m 2 -genesis "$GENESIS_HASH" -out wallet.json \
  alice.pub bob.pub carol.pub
clwallet address -wallet wallet.json
```

Before funding, compare the wallet address **and** genesis hash independently
on every device. The hash pins the local network and is separate from the
address. Save the trusted policy, address, toolchain and exact build. A change
to the compiled program changes the address. Keep the approved policy on each
signer and refuse replacements delivered with payment requests.

| Mode | Public keys supplied to policy | Approvals |
|---|---|---|
| pay44 | One mldsa44 | That owner |
| pay65 | One mldsa65 | That owner |
| hybrid | One mldsa65 and one ed25519 | Both |
| quorum | 1–128 distinct mldsa65 keys | Exactly `-m` distinct owners, from 1 to min(3, N) |

Only quorum uses `-m`. Each approval is an independent signature. The LogicSig
checks them on chain. In hybrid mode the ML-DSA owner has index 0 and the
Ed25519 owner has index 1. Quorum uses the zero-based public key order.

## Request, review and sign

**Coordinator.** Obtain a fresh validity window and network ID from a trusted
node. Set `TO` to the checksummed recipient address. The sample pays 123456
microAlgos. The SDK supplies the pinned profile's minimum fee including
LogicSig surcharges. Use `-fee` for an explicit flat fee up to 10000 microAlgos.

```sh
clwallet request -wallet wallet.json -to "$TO" -amount 123456 \
  -first "$FIRST" -last "$LAST" -genesis-id "$GENESIS_ID" -out payment.msgpack
clwallet qr-export -type request -wallet wallet.json -in payment.msgpack -out request-frames
```

**Alice and Carol, independently.** Import the unsigned request, or copy
the exact MessagePack file. Review the sender, recipient, amount, fee,
validity rounds, network, note and lease against trusted records. Only
proceed if all fields match. Alice runs the commands below. Carol changes
`alice` to `carol` on her device.

```sh
clwallet qr-import -type request -wallet wallet.json -out payment.msgpack request-frames/*.png
clwallet inspect -wallet wallet.json -request payment.msgpack
clwallet sign -wallet wallet.json -request payment.msgpack -key alice.age -out alice.json
clwallet qr-export -type approval -wallet wallet.json -request payment.msgpack \
  -in alice.json -out alice-approval
```

Signing displays the payment again and requires the full reviewed transaction
ID before unlocking the key. A change to the transaction requires new approvals.
Offline devices cannot check balances, expiry or current network fees.

**Coordinator.** Collect the two approvals. The import and assembly steps each
verify signatures against the original request. Use `verify` to check a single
approval received as a file.

```sh
clwallet qr-import -type approval -wallet wallet.json -request payment.msgpack \
  -out alice.json alice-approval/*.png
clwallet qr-import -type approval -wallet wallet.json -request payment.msgpack \
  -out carol.json carol-approval/*.png
clwallet verify -wallet wallet.json -request payment.msgpack -in alice.json
clwallet assemble -wallet wallet.json -request payment.msgpack \
  -out signed.txn carol.json alice.json
```

For a separate submission device, transfer `signed.txn` or use `-type signed`
in both QR commands. Include `-wallet wallet.json -request payment.msgpack` to
verify the complete LogicSig and match the expected transaction. Anyone with
the complete set of approvals and request can submit the payment during its
validity window. Simulate on the target network and check the transaction ID
and confirmation in the online client.

## Storage and transfer details

- Keys are PKCS#8 DER encrypted with [age](https://pkg.go.dev/filippo.io/age)
  in passphrase mode using scrypt with log2(N) = 18. Public files are PKIX
  PEM. Recover a public file with `clwallet public -key alice.age -out new.pub`.
  Use a strong unique passphrase and keep encrypted backups and passphrase
  recovery material separately. A lost passphrase cannot be reset. Unlocking
  exposes the key in process memory. Use a trusted offline machine.
- Prompts use [hidden terminal input](https://pkg.go.dev/golang.org/x/term).
  For automation, `-passphrase-stdin` reads one nonempty line from redirected
  input and skips repetition at creation. Use a protected pipe. Signing this
  way also requires `-confirm` with an independently reviewed full transaction
  ID. Keep secrets out of command arguments and shell history.
- Outputs require fresh paths and use mode 0600 for files and 0700 for QR
  directories on Unix. Approvals are SDK JSON. Keep the field names and order
  produced by the CLI. Keys and policies stay outside the QR protocol except
  for individual public keys.
- [QR exchange](https://pkg.go.dev/github.com/makiuchi-d/gozxing/qrcode)
  writes numbered PNGs. Import one QR per PNG or JPEG up to 8 MiB and 16
  megapixels, or use scanner text files with one frame per line. Supply files
  in any order. Identical repeats are allowed up to 128 total input frames.
  Missing, conflicting, mixed or damaged transfers fail before writing.
- The frame format is `CLW1:TYPE:ID:PART:COUNT:DATA`. TYPE is uppercase.
  ID is SHA-256 of the ASCII prefix `CLW1:TYPE:` followed by the entire file.
  ID and DATA use unpadded uppercase Base32. Parts start at 1. Each holds 512
  bytes except the last, with at most 64 parts. The checksum detects transfer
  errors. Authenticate public keys and review payments independently.
