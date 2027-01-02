#!/usr/bin/env bash
# Builds what a release of one module publishes, from the commit that is
# checked out: the source of the module, its SBOM (CycloneDX) and their
# SHA-256 sums. For the root module also the WebAssembly module of the
# directory wasm and the licenses of the code in it.
#
# The archive of a module under contrib also holds the source of the root
# module, since the replace directive of its go.mod points there.
#
#   release-assets.sh <module directory> <version> <output directory>
#
# The same commit gives the same source archive and, with the same version
# of Go, the same WebAssembly module.
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <module directory> <version> <output directory>" >&2
  exit 2
fi
dir=$1 version=$2
mkdir -p "$3"
out=$(cd "$3" && pwd)

cd "$(git rev-parse --show-toplevel)"
if [ ! -f "$dir/go.mod" ]; then
  echo "$dir has no go.mod" >&2
  exit 1
fi
sources=("$dir")
if [ "$dir" != . ]; then
  while read -r entry; do
    [ "$entry" = contrib ] || sources+=("$entry")
  done < <(git ls-tree --name-only HEAD)
fi
if [ -n "$(git status --porcelain --untracked-files=no -- "${sources[@]}")" ]; then
  echo "the source of $dir has changes that are not committed" >&2
  exit 1
fi

path=$(cd "$dir" && go mod edit -json | jq -r .Module.Path)
name=${path#github.com/moznion/}
base="${name//\//-}-$version"

git archive --format=tar --prefix="$base/" HEAD -- "${sources[@]}" | gzip -n > "$out/$base.tar.gz"

(cd "$dir" && go run github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0 \
  mod -json -licenses -type library -std -output "$out/$base.cdx.json" .)
# The replace directives leave the modules of this repository without a
# version in the SBOM. All are released at the same one.
jq --arg root github.com/moznion/go-reseal --arg version "$version" '
  (.metadata.component, .components[]?) |= (
    if .name == $root or (.name | startswith($root + "/")) then
      .version = $version | .purl |= sub("^(?<name>[^@?]+)(@[^?]*)?"; "\(.name)@" + $version)
    else . end)' "$out/$base.cdx.json" > "$out/$base.cdx.json.tmp"
mv "$out/$base.cdx.json.tmp" "$out/$base.cdx.json"

files=("$base.tar.gz" "$base.cdx.json")
if [ "$dir" = . ]; then
  wasm/build.sh "$out/$base.wasm"
  # The module holds the runtime and the standard library of Go, whose
  # license asks for its text beside a binary.
  {
    printf 'reseal (https://github.com/moznion/go-reseal)\n\n'
    cat LICENSE
    printf '\n\nThe Go runtime and standard library (https://go.dev)\n\n'
    cat "$(go env GOROOT)/LICENSE"
  } > "$out/$base.wasm.licenses.txt"
  files+=("$base.wasm" "$base.wasm.licenses.txt")
fi

(cd "$out" && shasum -a 256 "${files[@]}" > "$base.sha256")
echo "$base"
