#!/usr/bin/env bash
# Rehearses a release of every module without publishing anything: it
# checks that each module of the commit that is checked out builds when it
# is required the way a user requires it, at a version from a module proxy.
#
#   release-rehearsal.sh [parent directory]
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
#   4. requires each module from a new module, and builds and vets its
#      packages, with their tests. The go command ignores the replace
#      directives of a required module, so the other modules come from the
#      proxy too.
#
# It works in a directory of its own that it creates below the parent
# directory, or below the directory for temporary files without one, and
# removes when it ends. Nothing else in the parent directory is read,
# changed or removed, nothing is written outside the new directory, and
# the module cache of the user is only read.
set -euo pipefail

version=v0.999.0
root=github.com/moznion/go-reseal
top=$(git rev-parse --show-toplevel)
scripts=$top/.github/scripts
parent=${1:-${TMPDIR:-/tmp}}
mkdir -p "$parent"
# A new directory for every run: a module cache from an earlier run would
# answer for the modules of the repository with what they held then.
work=$(mktemp -d "$(cd "$parent" && pwd)/release-rehearsal.XXXXXX")
trap 'rm -rf "$work"' EXIT
tree=$work/tree proxy=$work/proxy stage=$work/stage modcache=$work/modcache
mkdir -p "$tree" "$proxy" "$stage"

# 1. The tracked files of HEAD, pinned.
git -C "$top" archive HEAD | tar -x -C "$tree"
cd "$tree"
"$scripts/pin-modules.sh" "$version" > /dev/null
git init -q
git add -A
mkdir -p .github/scripts
cp "$scripts/release-check.sh" "$scripts/semver.sh" .github/scripts/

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

# 4. Each module as a requirement of a new one. The modules of the repository come
# from the proxy on disk, everything else from the module cache of the user
# or from the public proxy.
cache=$(go env GOMODCACHE)/cache/download
export GOWORK=off GOFLAGS="-mod=mod -modcacherw" GONOSUMDB=$root GOMODCACHE=$modcache
export GOPROXY="file://$proxy,file://$cache,https://proxy.golang.org"
status=0
for dir in $dirs; do
  path=$root
  [ "$dir" = . ] || path=$root/$dir
  user=$work/user/$dir
  mkdir -p "$user"
  : > "$work/get.log"
  if (cd "$user" && go mod init example.com/user 2> /dev/null && go get -t "$path/...@$version" 2> "$work/get.log" &&
    test "$(go list -m -f '{{.Version}}{{if .Replace}} replaced{{end}}' "$path")" = "$version" &&
    test "$(go list -m -f '{{.Version}}{{if .Replace}} replaced{{end}}' "$root")" = "$version" &&
    go build "$path/..." && go vet "$path/..." && go test -count=1 -run '^$' "$path/..." > /dev/null); then
    echo "ok    $path"
  else
    echo "FAIL  $path"
    cat "$work/get.log" >&2
    status=1
  fi
done
exit "$status"
