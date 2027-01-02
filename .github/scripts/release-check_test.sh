#!/usr/bin/env bash
# Tests release-check.sh, release-tags.sh and pin-modules.sh on a repository of their own.
set -euo pipefail

scripts=$(cd "$(dirname "$0")" && pwd)
repo=$(mktemp -d)
trap 'rm -rf "$repo"' EXIT
cd "$repo"
git init -q
mkdir -p .github/scripts contrib/a/integration contrib/b/v2 contrib/c untracked
cp "$scripts/release-check.sh" "$scripts/release-tags.sh" "$scripts/pin-modules.sh" "$scripts/semver.sh" .github/scripts/
root=github.com/moznion/go-reseal
printf 'module %s\n\ngo 1.25\n' "$root" > go.mod
printf 'module %s/contrib/a\n\ngo 1.25\n\nrequire %s v0.0.0\n\nreplace %s => ../..\n' "$root" "$root" "$root" > contrib/a/go.mod
printf 'module %s/contrib/b/v2\n\ngo 1.25\n' "$root" > contrib/b/v2/go.mod
printf 'module %s/contrib/c\n\ngo 1.25\n\nrequire (\n\texample.com/other v1.0.0\n\t%s v0.0.0\n\t%s/contrib/a v0.0.0\n)\n\nreplace (\n\texample.com/other => ../../copies/other\n\t%s => ../..\n\t%s/contrib/a => ../a\n)\n' "$root" "$root" "$root" "$root" "$root" > contrib/c/go.mod
# A copy of a module of someone else, and one of a module of this repository.
mkdir -p copies/other copies/root
printf 'module example.com/other\n\ngo 1.25\n' > copies/other/go.mod
cp go.mod copies/root/go.mod
printf 'module %s/untracked\n\ngo 1.25\n' "$root" > untracked/go.mod
printf 'module %s/contrib/a/integration\n\ngo 1.25\n' "$root" > contrib/a/integration/go.mod
git add go.mod contrib copies .github

failures=0
# accepts <tag> <expected output on one line>
accepts() {
  local got
  if ! got=$(.github/scripts/release-check.sh "$1" 2>&1 | tr '\n' ' '); then
    echo "FAIL $1: refused: $got"; failures=$((failures + 1)); return
  fi
  if [ "$got" != "$2 " ]; then
    echo "FAIL $1: got '$got', want '$2 '"; failures=$((failures + 1))
  fi
}
# refuses <tag> <part of the message>
refuses() {
  local got
  if got=$(.github/scripts/release-check.sh "$1" 2>&1); then
    echo "FAIL $1: accepted: $got"; failures=$((failures + 1)); return
  fi
  case "$got" in
    *"$2"*) ;;
    *) echo "FAIL $1: refused with '$got', want '$2'"; failures=$((failures + 1)) ;;
  esac
}

accepts v1.2.3 "dir=. version=v1.2.3 prerelease="
accepts v0.1.0 "dir=. version=v0.1.0 prerelease="
accepts v1.0.0-rc.1 "dir=. version=v1.0.0-rc.1 prerelease=true"
accepts contrib/b/v2/v2.0.1 "dir=contrib/b/v2 version=v2.0.1 prerelease="
# A numeric identifier of a prerelease has no leading zero; one with a
# letter or a hyphen may begin with a zero.
accepts v1.2.3-0 "dir=. version=v1.2.3-0 prerelease=true"
accepts v1.2.3-01a "dir=. version=v1.2.3-01a prerelease=true"
accepts v1.2.3-0-1 "dir=. version=v1.2.3-0-1 prerelease=true"
accepts v1.2.3-rc.0.10 "dir=. version=v1.2.3-rc.0.10 prerelease=true"

refuses 1.2.3 "names no module version"
refuses release-1 "names no module version"
refuses v1.2 "not a semantic version"
refuses v01.2.3 "not a semantic version"
refuses v1.2.3+build "not a semantic version"
refuses v1.2.3-01 "not a semantic version"
refuses v1.2.3-rc.01 "not a semantic version"
refuses v1.2.3-00 "not a semantic version"
refuses v1.2.3-1.02.x "not a semantic version"
refuses v1.2.3- "not a semantic version"
refuses v1.2.3-rc..1 "not a semantic version"
refuses v1.2.3-rc. "not a semantic version"
refuses v1.2.3-rc_1 "not a semantic version"
refuses 'v1.2.3;echo' "not a semantic version"
refuses contrib/a/vnext "not a semantic version"
refuses v2.0.0 "does not end in /v2"
refuses contrib/b/v2/v3.0.0 "does not end in /v3"
refuses contrib/b/v2/v1.0.0 "is of major version 2"
refuses contrib/b/v2/v0.3.0 "is of major version 2"
refuses contrib/missing/v1.0.0 "is not a module of this repository"
refuses untracked/v1.0.0 "is not a module of this repository"
refuses contrib/../v1.0.0 "is not a module of this repository"
refuses /v1.0.0 "is not a module of this repository"
refuses contrib/a/v1.0.0 "requires $root@v0.0.0, not v1.0.0"
refuses contrib/c/v1.0.0 "has a replace directive for example.com/other"

# Pinned, the modules of the repository require one another at the version;
# other lines stay, the replace directives among them.
.github/scripts/pin-modules.sh v1.4.0 > /dev/null
accepts contrib/a/v1.4.0 "dir=contrib/a version=v1.4.0 prerelease="
refuses contrib/a/v1.4.1 "requires $root@v1.4.0, not v1.4.1"
refuses contrib/c/v1.4.0 "has a replace directive for example.com/other" # not ours to pin
want="example.com/other@v1.0.0 $root@v1.4.0 $root/contrib/a@v1.4.0 | example.com/other $root $root/contrib/a"
got=$(cd contrib/c && go mod edit -json | jq -r '([.Require[] | .Path + "@" + .Version] | join(" ")) + " | " + ([(.Replace // [])[] | .Old.Path] | join(" "))')
if [ "$got" != "$want" ]; then
  echo "FAIL pin: contrib/c is '$got', want '$want'"; failures=$((failures + 1))
fi
# A replace directive may only put a module of this repository in the place of
# itself.
for replacement in example.com/fork@v1.0.0 ../b/v2 ../missing ../../.. ../../copies/root; do
  (cd contrib/a && go mod edit -replace="$root=$replacement")
  refuses contrib/a/v1.4.0 "has a replace directive for $root"
done
(cd contrib/a && go mod edit -replace="$root=../..")
accepts contrib/a/v1.4.0 "dir=contrib/a version=v1.4.0 prerelease="
if [ "$(cat .github/release-version)" != v1.4.0 ]; then
  echo "FAIL pin: .github/release-version is '$(cat .github/release-version)', want v1.4.0"; failures=$((failures + 1))
fi
# A version that is refused changes no go.mod and not the version to release.
pinned=$(cat .github/release-version go.mod contrib/*/go.mod contrib/b/v2/go.mod)
for version in 1.4.0 v1.4 v1.4.0-01 v1.4.0-rc.01; do
  if .github/scripts/pin-modules.sh "$version" > /dev/null 2>&1; then
    echo "FAIL pin: accepted $version"; failures=$((failures + 1))
  fi
done
if [ "$pinned" != "$(cat .github/release-version go.mod contrib/*/go.mod contrib/b/v2/go.mod)" ]; then
  echo "FAIL pin: a refused version changed a file"; failures=$((failures + 1))
fi
.github/scripts/pin-modules.sh v1.5.0-rc.1 > /dev/null
accepts contrib/a/v1.5.0-rc.1 "dir=contrib/a version=v1.5.0-rc.1 prerelease=true"

(cd contrib/a && go mod edit -module="$root/contrib/other")
refuses contrib/a/v1.5.0-rc.1 "declares the module $root/contrib/other, not $root/contrib/a"
(cd contrib/a && go mod edit -module="$root/contrib/a")

# The tags of a release: the root module and those directly under contrib. A
# module that cannot be released refuses the whole release.
if got=$(.github/scripts/release-tags.sh v1.5.0-rc.1 2> /dev/null) || [ -n "$got" ]; then
  echo "FAIL tags: contrib/c has a replace directive, got '$got'"; failures=$((failures + 1))
fi
(cd contrib/c && go mod edit -dropreplace=example.com/other)
want="v1.5.0-rc.1 contrib/a/v1.5.0-rc.1 contrib/c/v1.5.0-rc.1 "
got=$(.github/scripts/release-tags.sh v1.5.0-rc.1 2>&1 | tr '\n' ' ') || true
if [ "$got" != "$want" ]; then
  echo "FAIL tags: got '$got', want '$want'"; failures=$((failures + 1))
fi
(cd contrib/c && go mod edit -require="$root/contrib/a/integration@v1.5.0-rc.1" -replace="$root/contrib/a/integration=../a/integration")
accepts contrib/c/v1.5.0-rc.1 "dir=contrib/c version=v1.5.0-rc.1 prerelease=true"
got=$(.github/scripts/release-tags.sh v1.5.0-rc.1 2>&1) || true
case "$got" in
  *"requires $root/contrib/a/integration, which is not released"*) ;;
  *) echo "FAIL tags: contrib/c requires a module that is not released, got '$got'"; failures=$((failures + 1)) ;;
esac
if .github/scripts/release-tags.sh v1.5.0 > /dev/null 2>&1; then
  echo "FAIL tags: accepted a version the modules are not pinned to"; failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures failures"
  exit 1
fi
echo "ok"
