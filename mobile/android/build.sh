#!/usr/bin/env bash
# Build the native bridge from the same checkout as the coordinator.
set -euo pipefail
cd "$(dirname "$0")"
app=$PWD
sdk=${ANDROID_HOME:?Set ANDROID_HOME to the Android SDK}
export ANDROID_NDK_HOME=${ANDROID_NDK_HOME:-$sdk/ndk/29.0.14206865}
export GOBIN="$app/libs/tools"
export PATH="$GOBIN:$PATH"
mkdir -p "$GOBIN" "$app/libs/assets"

(
  cd ../../cmd/clwallet
  go install tool
  gomobile bind -target=android/arm64,android/amd64 -androidapi 28 -trimpath \
    -ldflags="-s -w" -o "$app/libs/companion.aar" ./companion

  {
    echo 'CryptoLab'
    cat ../../LICENSE
    echo 'TealGo'
    tealgo=$(go list -m -f '{{.Dir}}' github.com/AlgoNode/tealgo)
    cat "$tealgo/LICENSE" "$tealgo/stdlib/LICENSE"
    echo 'Go'
    cat "$(go env GOROOT)/LICENSE"
    go list -deps -f '{{with .Module}}{{.Path}} {{.Dir}}{{end}}' ./companion \
      | sort -u | while read -r name dir; do
          case "$name" in ''|github.com/AlgoNode/tealgo*) continue ;; esac
          printf '\n%s\n' "$name"
          cat "$dir/LICENSE"
        done
    echo 'Go mobile bindings'
    cat "$(go list -m -f '{{.Dir}}' golang.org/x/mobile)/LICENSE"
    echo 'AndroidX and Material Components'
    cat "$app/Apache-2.0.txt"
  } > "$app/libs/assets/NOTICES.txt"
)

"${GRADLE:-gradle}" --no-daemon testDebugUnitTest lintDebug assembleEvaluation
apk=build/outputs/apk/evaluation/CryptoLab-evaluation.apk
tools="$sdk/build-tools/36.0.0"
"$tools/apksigner" verify "$apk"
"$tools/zipalign" -c -P 16 4 "$apk"
permissions=$("$tools/aapt" dump permissions "$apk")
if grep -Fq android.permission.INTERNET <<<"$permissions"; then
  echo 'Unexpected network permission' >&2
  exit 1
fi
printf '%s\n' "$permissions"
sha256sum "$apk"
