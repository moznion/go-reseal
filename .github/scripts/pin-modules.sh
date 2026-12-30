#!/usr/bin/env bash
# Makes the modules of this repository require each other at a released
# version instead of the directory next to them: it drops every replace
# directive for a module of the repository from every go.mod below the
# current directory and sets the requirements on those modules to the
# version.
#
#   pin-modules.sh <version>
#
# All modules are pinned to the same version. The modules are developed
# with replace directives, so that a change of the core and of a module
# that uses it is tested together; a module with a replace directive cannot
# be required by another one, so a release is tagged on a commit that this
# script prepared, after the version of the core it names is published.
# The script does not touch go.sum: run "go mod tidy" in each module once
# the version can be downloaded.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <version>" >&2
  exit 2
fi
version=$1
semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if ! [[ $version =~ $semver ]]; then
  echo "$version is not a semantic version" >&2
  exit 1
fi
root=github.com/moznion/go-reseal

find . -name go.mod -not -path './_*' -not -path '*/node_modules/*' | sort | while read -r file; do
  dir=$(dirname "$file")
  mod=$(cd "$dir" && go mod edit -json)
  edits=()
  while read -r path; do
    edits+=("-dropreplace=$path")
  done < <(jq -r --arg root "$root" '(.Replace // [])[] | .Old.Path | select(. == $root or startswith($root + "/"))' <<< "$mod")
  while read -r path; do
    edits+=("-require=$path@$version")
  done < <(jq -r --arg root "$root" '(.Require // [])[] | .Path | select(. == $root or startswith($root + "/"))' <<< "$mod")
  if [ "${#edits[@]}" -gt 0 ]; then
    (cd "$dir" && go mod edit "${edits[@]}")
    echo "$file"
  fi
done
