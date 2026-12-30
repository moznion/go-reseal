#!/usr/bin/env bash
# Rehearses a release of every module without publishing anything: it
# checks that each module of the commit that is checked out builds when it
# is required the way a user requires it, at a version from a module proxy
# and without a replace directive.
#
#   release-rehearsal.sh [work directory]
#
# The modules of this repository are developed with replace directives, so
# the ordinary tests never see a module the way "go get" delivers it: with
# the files of its own directory only, and with the other modules at the
# versions its go.mod names. The rehearsal
#
#   1. copies the tracked files of HEAD and pins the modules to one version
#      with pin-modules.sh,
#   2. checks each module with release-check.sh, as the release does,
#   3. puts each module into a module proxy on disk, as the zip file the
#      public proxy would serve,
#   4. builds and vets each module, with its tests, from that zip alone,
#      with the other modules taken from the proxy.
#
# Nothing is written outside the work directory, and the module cache of
# the user is only read.
set -euo pipefail

version=v0.999.0
root=github.com/moznion/go-reseal
top=$(git rev-parse --show-toplevel)
scripts=$top/.github/scripts
work=${1:-$(mktemp -d)}
mkdir -p "$work"
work=$(cd "$work" && pwd)
tree=$work/tree proxy=$work/proxy stage=$work/stage modcache=$work/modcache
# A module cache from an earlier run would answer for the modules of the
# repository with what they held then.
rm -rf "$tree" "$proxy" "$stage" "$modcache"
mkdir -p "$tree" "$proxy" "$stage"

# 1. The tracked files of HEAD, pinned.
git -C "$top" archive HEAD | tar -x -C "$tree"
cd "$tree"
"$scripts/pin-modules.sh" "$version" > /dev/null
git init -q
git add -A
mkdir -p .github/scripts
cp "$scripts/release-check.sh" .github/scripts/

dirs=$(git ls-files 'go.mod' '*/go.mod' | xargs -n1 dirname | sort)

# 2. The checks of the release.
for dir in $dirs; do
  tag=$version
  [ "$dir" = . ] || tag=$dir/$version
  .github/scripts/release-check.sh "$tag" > /dev/null
done

# 3. A module proxy on disk. A module holds the files of its directory
# without the directories of the modules below it.
for dir in $dirs; do
  path=$root
  [ "$dir" = . ] || path=$root/$dir
  out=$proxy/$path/@v
  mkdir -p "$out" "$stage/$path@$version"
  git ls-files -- "$dir" | while read -r file; do
    owner=$(dirname "$file")
    while [ ! -f "$owner/go.mod" ]; do owner=$(dirname "$owner"); done
    [ "$owner" = "$dir" ] || continue
    rel=$file
    [ "$dir" = . ] || rel=${file#"$dir"/}
    mkdir -p "$stage/$path@$version/$(dirname "$rel")"
    cp "$file" "$stage/$path@$version/$rel"
  done
  (cd "$stage" && zip -q -r -X "$out/$version.zip" "$path@$version")
  cp "$dir/go.mod" "$out/$version.mod"
  echo "$version" > "$out/list"
  echo "{\"Version\":\"$version\",\"Time\":\"2000-01-01T00:00:00Z\"}" > "$out/$version.info"
done

# 4. Each module from its zip alone. The modules of the repository come
# from the proxy on disk, everything else from the module cache of the user
# or from the public proxy.
cache=$(go env GOMODCACHE)/cache/download
export GOWORK=off GOFLAGS="-mod=mod -modcacherw" GONOSUMDB=$root GOMODCACHE=$modcache
export GOPROXY="file://$proxy,file://$cache,https://proxy.golang.org"
status=0
for dir in $dirs; do
  path=$root
  [ "$dir" = . ] || path=$root/$dir
  if (cd "$stage/$path@$version" && go build ./... && go vet ./... && go test -count=1 -run '^$' ./... > /dev/null); then
    echo "ok    $path"
  else
    echo "FAIL  $path"
    status=1
  fi
done
exit "$status"
