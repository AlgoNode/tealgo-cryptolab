# CryptoLab for Android

This offline companion signs experimental AVM 14 ALGO payments with the
[same Go wallet SDK](../../wallet/README.md) as the
[desktop coordinator](../../cmd/clwallet/README.md). It exchanges CLW1 QR
frames with the coordinator. The phone returns one detachable approval.
The coordinator verifies and assembles the transaction. Neither broadcasts.

Use a 64-bit ARM or x86 Android device running Android 9 or later. This is
a test build. Use synthetic keys and funds. The app has no Internet permission.
For a disconnected workflow, put the device in airplane mode, keep Wi-Fi off,
use a trusted offline keyboard and use local storage for document transfers.

## Pair the signer

1. On the phone, tap **Create signing key**. Use ML-DSA-65 for quorum, hybrid
   or pay65 and ML-DSA-44 for pay44. A hybrid also requires a separate
   Ed25519 signer. Choose a long, unique passphrase and repeat it. To restore
   a key, select **Import encrypted key** and open the clwallet age file.
2. On the coordinator, build the matching desktop binary with Go 1.27 or
   later from the checkout root. Scan the phone's public key before creating
   the policy. Camera input uses FFmpeg on Linux or macOS.

   ```sh
   go -C cmd/clwallet build -o "$PWD/clwallet" .
   ./clwallet qr-import -type public -camera 0 -out phone.pub
   ```

3. Tap **Done** and **Back up encrypted key**. Keep the encrypted file and
   recovery passphrase separately. Check that the backup restores the same
   public key on an isolated device before relying on it. The app holds one
   encrypted key. Clearing app data or uninstalling removes the local copy.
   The passphrase cannot be reset. Never send a signing key to a coordinator.
4. Verify the public key independently. Create the wallet with a trusted
   base64 genesis hash. For a single ML-DSA-65 owner, run the following.

   ```sh
   ./clwallet policy -mode pay65 -genesis "$GENESIS_HASH" -out wallet.json phone.pub
   ./clwallet tui -wallet wallet.json
   ```

   For multiple owners, follow the [2-of-3 setup](../../cmd/clwallet/README.md#set-up-a-2-of-3-wallet).
   Keep the same ordered public keys, policy, source revision and build.
5. Copy the public `wallet.json` file to the phone using local storage.
   Tap **Import wallet policy**. Compare the full address and genesis hash
   with trusted records before accepting. A different compiled LogicSig
   changes the escrow address. Use **Review another policy** to switch.
   A payment QR cannot replace the saved policy.

## Sign a payment

- On the coordinator, press **N** to prepare a payment or **O** to open a
  request. Press **R** to display the animated request.
- Tap **Scan payment request** on the phone and grant camera access. Keep the
  full code and white border visible. Frames can arrive in any order. Repeats
  do not advance the count. If a transfer is mixed or times out, restart it.
  The camera stops on completion, cancellation or leaving the screen. For
  file exchange, **Open request file** accepts the same unsigned MessagePack.
- Check every detail against independent instructions. Scroll through the
  recipient, ALGO amount, fee, validity rounds, sender, network, note, lease
  and full transaction ID. An offline signer cannot check balances, expiry
  or current network conditions. The last eight characters are a confirmation
  prompt. The Go signer checks the full ID and signs the reviewed transaction.
- Enter the eight characters and passphrase, then tap **Sign this payment**.
  Each unlock applies to one payment. On the desktop press **C** with that
  request open. Scan the animated approval. Use **Pause / resume** or
  **Next frame** if needed. Alternatively save the approval JSON locally
  and press **I** on the coordinator to import it.
- Collect the required distinct approvals and press **A** to assemble.
  Anyone with enough approvals and the original request can submit the payment
  while it is valid. Protect those files. Leaving the approval screen clears
  playback. Scan or save the approval first.

## Build and verification

Install Go 1.27, JDK 21, Gradle 8.14.3, Android SDK platform 36, Build Tools
36.0.0 and NDK 29.0.14206865. Set ANDROID_HOME to the SDK root. Set GRADLE
to an absolute executable path if Gradle is outside PATH.

```sh
./mobile/android/build.sh
go -C cmd/clwallet test -count=1 -v ./...
TEALGO_ALGOD="$PWD/out/node/algod" go -C cmd/clwallet test -count=1 -v ./...
```

The script generates the native bindings from [companion](../../cmd/clwallet/companion/companion.go)
using [gomobile](https://pkg.go.dev/golang.org/x/mobile/cmd/gomobile).
It runs Android UI tests and lint, builds an evaluation APK and checks its
signature, page alignment and permissions. The result is
`mobile/android/build/outputs/apk/evaluation/CryptoLab-evaluation.apk`.
The evaluation variant uses the build machine's Android debug signing key with
debugging disabled. Another build signed by a different key cannot update
the installed app in place. Back up the encrypted key before uninstalling.
The app uses [CameraX](https://developer.android.com/media/camera/camerax/analyze)
and the [Android document picker](https://developer.android.com/training/data-storage/shared/documents-files).
Keys are age-encrypted PKCS#8 in app-private storage. There is no hardware
keystore isolation. Allow roughly 256 MiB for scrypt alone during unlock.

The Go tests cover padded camera images, out-of-order frames, duplicate scans,
desktop recovery of a phone key and approval verification in all four modes.
The ledger run requires the pinned node, which `./check.sh ledger` gets. Robolectric
exercises Android controls and lifecycle handling. Before field use, test
the full exchange on the target device, including camera access, permission
denial, backup restoration and rejection of an altered payment.
