#!/usr/bin/env bash
# Builds what a release of one module publishes, from the commit that is
# checked out: the source of the module, its SBOM (CycloneDX) and their
# SHA-256 sums.
#
#   release-assets.sh <module directory> <version> <output directory>
#
# The same commit gives the same source archive.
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
if [ -n "$(git status --porcelain --untracked-files=no -- "$dir")" ]; then
  echo "$dir has changes that are not committed" >&2
  exit 1
fi

path=$(cd "$dir" && go mod edit -json | jq -r .Module.Path)
name=${path#github.com/moznion/}
base="${name//\//-}-$version"

git archive --format=tar --prefix="$base/" HEAD -- "$dir" | gzip -n > "$out/$base.tar.gz"

(cd "$dir" && go run github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0 \
  mod -json -licenses -type library -std -output "$out/$base.cdx.json" .)

(cd "$out" && shasum -a 256 "$base.tar.gz" "$base.cdx.json" > "$base.sha256")
echo "$base"
