#!/usr/bin/env bash
# Prints the tags of a release, one on each line: that of the root module and
# those of the modules directly under contrib, all at one version.
#
#   release-tags.sh <version>
#
# A module below another one, such as contrib/postgres/integration, holds
# tests only and is not released. The script fails, and prints nothing, when
# release-check.sh refuses one of the tags, or when a released module requires
# a module of this repository that is not released.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <version>" >&2
  exit 2
fi
version=$1
root=github.com/moznion/go-reseal
cd "$(git rev-parse --show-toplevel)"
tags=$version
for file in $(git ls-files -- ':(glob)contrib/*/go.mod'); do
  tags+=$'\n'$(dirname "$file")/$version
done
while read -r tag; do
  .github/scripts/release-check.sh "$tag" > /dev/null
  dir=.
  [ "$tag" = "$version" ] || dir=${tag%/*}
  while read -r path; do
    required=${path#"$root"}/$version
    if ! grep -Fxq -e "${required#/}" <<< "$tags"; then
      echo "::error::$dir/go.mod requires $path, which is not released" >&2
      exit 1
    fi
  done < <(cd "$dir" && go mod edit -json | jq -r --arg root "$root" '(.Require // [])[].Path | select(. == $root or startswith($root + "/"))')
done <<< "$tags"
echo "$tags"
