#!/usr/bin/env bash
# Makes the modules of this repository require each other at a version: in
# every go.mod below the current directory it sets the requirements on those
# modules to the version. It writes the version to .github/release-version, the
# one that tagpr tags, so that the two cannot differ.
#
#   pin-modules.sh <version>
#
# All modules are released together at one version, from one commit, and
# tagpr runs this script for the pull request that proposes the release. The
# replace directives stay: they make the working tree stand in for that
# version in this repository, and the go command ignores them in a module
# that another one requires. They also keep the modules of the repository out
# of go.sum.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <version>" >&2
  exit 2
fi
version=$1
# shellcheck source=.github/scripts/semver.sh
. "$(dirname "$0")/semver.sh"
if ! semver_parse "$version"; then
  echo "$version is not a semantic version" >&2
  exit 1
fi
root=github.com/moznion/go-reseal

find . -name go.mod -not -path './_*' -not -path '*/node_modules/*' | sort | while read -r file; do
  dir=$(dirname "$file")
  mod=$(cd "$dir" && go mod edit -json)
  edits=()
  while read -r path; do
    edits+=("-require=$path@$version")
  done < <(jq -r --arg root "$root" '(.Require // [])[] | .Path | select(. == $root or startswith($root + "/"))' <<< "$mod")
  if [ "${#edits[@]}" -gt 0 ]; then
    (cd "$dir" && go mod edit "${edits[@]}")
    echo "$file"
  fi
done
echo "$version" > .github/release-version
