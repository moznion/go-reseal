#!/usr/bin/env bash
# Reads the module and the version from a release tag and checks that the
# module can be required at that version. v1.2.3 names the root module,
# contrib/awskms/v1.2.3 the module in contrib/awskms.
#
#   release-check.sh <tag>
#
# On success it prints dir, version, major and prerelease as name=value
# lines. It fails when the tag names no module version, the version is not
# a semantic version, the directory is not a module of this repository,
# go.mod has a replace directive, or the major version of the tag is not
# the one in the path of the module (none for 0 and 1, /v2 and so on
# above): another module cannot require such a module at this tag.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <tag>" >&2
  exit 2
fi
tag=$1
fail() {
  echo "::error::$1" >&2
  exit 1
}

case "$tag" in
  v*) dir=. version=$tag ;;
  */v*) dir=${tag%/v*} version=v${tag##*/v} ;;
  *) fail "$tag names no module version" ;;
esac
semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if ! [[ $version =~ $semver ]]; then
  fail "$version is not a semantic version"
fi
major=${BASH_REMATCH[1]}
prerelease=${BASH_REMATCH[4]:+true}

cd "$(git rev-parse --show-toplevel)"
# The directory as git knows it: no "..", no absolute path, no trailing
# slash gets past this.
want=go.mod
[ "$dir" = . ] || want=$dir/go.mod
if [ "$(git ls-files -- "$want")" != "$want" ]; then
  fail "$dir is not a module of this repository"
fi

mod=$(cd "$dir" && go mod edit -json)
if ! jq -e '(.Replace // []) | length == 0' > /dev/null <<< "$mod"; then
  fail "$dir/go.mod has a replace directive"
fi
path=$(jq -r .Module.Path <<< "$mod")
if [ "$major" -ge 2 ] && [[ $path != */v$major ]]; then
  fail "$path does not end in /v$major"
fi
if [ "$major" -lt 2 ] && [[ $path =~ /v([2-9]|[1-9][0-9]+)$ ]]; then
  fail "$path is of major version ${BASH_REMATCH[1]}, the tag of major version $major"
fi

echo "dir=$dir"
echo "version=$version"
echo "major=$major"
echo "prerelease=$prerelease"
