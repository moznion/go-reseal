#!/usr/bin/env bash
# Reads the module and the version from a release tag and checks that the
# module can be required at that version. v1.2.3 names the root module,
# contrib/awskms/v1.2.3 the module in contrib/awskms.
#
#   release-check.sh <tag>
#
# On success it prints dir, version and prerelease as name=value
# lines. It fails when the tag names no module version, the version is not
# a semantic version, the directory is not a module of this repository or its
# go.mod declares the path of another one, or
# the major version of the tag is not the one in the path of the module (none
# for 0 and 1, /v2 and so on above): another module cannot require such a
# module at this tag. It also fails when go.mod requires a module of this
# repository at another version than that of the tag, or has a replace
# directive other than one that puts a module of this repository in the place
# of itself: the go command ignores the replace directives of a module that
# another one requires, so a user would get other code than was tested here.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <tag>" >&2
  exit 2
fi
tag=$1
# shellcheck source=.github/scripts/semver.sh
. "$(dirname "$0")/semver.sh"
fail() {
  echo "::error::$1" >&2
  exit 1
}

case "$tag" in
  v*) dir=. version=$tag ;;
  */v*) dir=${tag%/v*} version=v${tag##*/v} ;;
  *) fail "$tag names no module version" ;;
esac
if ! semver_parse "$version"; then
  fail "$version is not a semantic version"
fi
major=$semver_major
prerelease=$semver_prerelease

cd "$(git rev-parse --show-toplevel)"
# The directory as git knows it: no "..", no absolute path, no trailing
# slash gets past this.
want=go.mod
[ "$dir" = . ] || want=$dir/go.mod
if [ "$(git ls-files -- "$want")" != "$want" ]; then
  fail "$dir is not a module of this repository"
fi

mod=$(cd "$dir" && go mod edit -json)
root=github.com/moznion/go-reseal
# shellcheck disable=SC2016 # $root is a variable of jq
own='def own: . == $root or startswith($root + "/");'
while IFS=$'\t' read -r old new; do
  # The path of a module names its directory. A replacement that is another
  # module has no "./" or "../"; git refuses a directory outside the
  # repository.
  expected=${old#"$root"}/go.mod target=''
  if [[ $old == "$root" || $old == "$root"/* ]] && [[ $new/ == ./* || $new/ == ../* ]]; then
    target=$(cd "$dir" && git ls-files --full-name -- "$new/go.mod" 2> /dev/null) || target=''
  fi
  if [ "$target" != "${expected#/}" ]; then
    fail "$dir/go.mod has a replace directive for $old"
  fi
done < <(jq -r '(.Replace // [])[] | [.Old.Path, .New.Path + (if .New.Version then "@" + .New.Version else "" end)] | @tsv' <<< "$mod")
unpinned=$(jq -r --arg root "$root" --arg version "$version" "$own"'[(.Require // [])[] | select((.Path | own) and .Version != $version) | .Path + "@" + .Version] | join(" ")' <<< "$mod")
if [ -n "$unpinned" ]; then
  fail "$dir/go.mod requires $unpinned, not $version"
fi
path=$(jq -r .Module.Path <<< "$mod")
expected=$root
[ "$dir" = . ] || expected=$root/$dir
if [ "$path" != "$expected" ] && [[ $path != "$expected"/v$major || $major -lt 2 ]]; then
  fail "$dir/go.mod declares the module $path, not $expected"
fi
if [ "$major" -ge 2 ] && [[ $path != */v$major ]]; then
  fail "$path does not end in /v$major"
fi
if [ "$major" -lt 2 ] && [[ $path =~ /v([2-9]|[1-9][0-9]+)$ ]]; then
  fail "$path is of major version ${BASH_REMATCH[1]}, the tag of major version $major"
fi

echo "dir=$dir"
echo "version=$version"
echo "prerelease=$prerelease"
