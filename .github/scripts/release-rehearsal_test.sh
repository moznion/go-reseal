#!/usr/bin/env bash
# Runs release-rehearsal.sh in a parent directory that already holds files
# under the names the rehearsal uses, and checks that the rehearsal passes,
# leaves those files as they were and leaves nothing of its own behind.
set -euo pipefail

scripts=$(cd "$(dirname "$0")" && pwd)
parent=$(mktemp -d)
trap 'rm -rf "$parent"' EXIT
for name in tree proxy stage modcache; do
  mkdir -p "$parent/$name/sub"
  echo "not of the rehearsal: $name" > "$parent/$name/sub/file"
done
echo "not of the rehearsal" > "$parent/file"
listing() { (cd "$parent" && find . -type f | sort | xargs shasum -a 256); }
before=$(listing)

status=0
"$scripts/release-rehearsal.sh" "$parent" || status=$?

after=$(listing)
if [ "$before" != "$after" ]; then
  echo "FAIL the files of the parent directory changed:"
  diff <(echo "$before") <(echo "$after") || true
  status=1
fi
left=$(cd "$parent" && find . -mindepth 1 -maxdepth 1 | sort | tr '\n' ' ')
if [ "$left" != "./file ./modcache ./proxy ./stage ./tree " ]; then
  echo "FAIL the parent directory holds: $left"
  status=1
fi
exit "$status"
