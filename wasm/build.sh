#!/usr/bin/env bash
# Builds the WebAssembly module. The same source and the same version of Go
# give the same file: the settings, the environment and the workspace of the
# user are left out.
#
#   wasm/build.sh <output file>
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <output file>" >&2
  exit 2
fi
mkdir -p "$(dirname "$1")"
out=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")

cd "$(dirname "$0")/.."
GOENV=off GOWORK=off CGO_ENABLED=0 GOOS=wasip1 GOARCH=wasm GOWASM='' GOFIPS140=off GOFLAGS='' GOEXPERIMENT='' \
  go build -buildmode=c-shared -trimpath -buildvcs=false -ldflags='-s -w' -o "$out" ./wasm
