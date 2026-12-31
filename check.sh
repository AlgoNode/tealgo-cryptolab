#!/usr/bin/env bash
# Usage: ./check.sh [packages] [ledger] [scripts]
# Runs the named checks, or all of them. The compiler comes as a Go module, in the
# version that ledger/go.mod names. ledger needs a node. It gets one into out/node,
# about 200 MB, unless TEALGO_ALGOD names the program algod.
set -euo pipefail
export TEALGO_FALLBACK=refuse # a program without the proof of the optimizer fails
cd "$(dirname "$0")"

packages() { # the packages, the Go helpers and the wallet, without a node
  local unformatted file set tealgo=$PWD/out/tealgo
  unformatted=$(gofmt -l .)
  [[ -z "$unformatted" ]] || { echo "run gofmt -w on: $unformatted" >&2; return 1; }
  go vet ./...
  go test ./...
  for module in wallet wallet/ledger ledger cmd/clwallet; do go -C "$module" vet ./...; done
  go -C wallet test ./...
  mkdir -p out
  go -C ledger build -o "$tealgo" github.com/AlgoNode/tealgo/cmd/tealgo
  rm -rf out/programs
  mkdir out/programs
  for file in examples/testdata/*.go testdata/library/*.go; do
    set=()
    case $file in # any keys, only the length counts
      */pay44.go) set=(-D "OWNER=$(bytes 1312)") ;;
      */pay65.go) set=(-D "OWNER=$(bytes 1952)") ;;
      */hybrid.go) [[ $file != examples/* ]] || set=(-D "OWNER=$(bytes 1952)" -D "EDKEY=$(bytes 32)") ;;
      */quorum.go) set=(-D "OWNERS=$(bytes 96)" -D M=3) ;;
    esac
    "$tealgo" build -avm 14 -o "out/programs/${file//\//_}" "${set[@]}" "$file"
  done
}
bytes() { printf '0x'; printf '07%.0s' $(seq "$1"); }
ledger() { # signed calls and payments on a private node
  if [[ -z "${TEALGO_ALGOD:-}" ]]; then
    eval "$(bash "$(go -C ledger list -m -f '{{.Dir}}' github.com/AlgoNode/tealgo/tealtest)/node.sh" out/node)"
  fi
  for module in ledger wallet/ledger cmd/clwallet; do go -C "$module" test -count=1 ./...; done
}
scripts() {
  shellcheck -x -e SC2013,SC2016 check.sh mutants.sh mobile/android/build.sh # they source the other two
}

[[ $# -gt 0 ]] || set -- packages ledger scripts
for name; do
  case $name in
  packages | ledger | scripts) ;;
  *) sed -n '2s/^# //p' "$0" >&2 && exit 2 ;;
  esac
done
for name; do
  echo "== $name"
  "$name"
done
