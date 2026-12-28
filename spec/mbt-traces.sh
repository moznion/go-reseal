#!/usr/bin/env bash
# Writes runs of spec/lease.qnt as traces for the model-based test of the
# managed Engine (managed/mbt_lease_test.go).
#
# usage: spec/mbt-traces.sh <directory> [number of traces] [seed]
#        spec/mbt-traces.sh --pack <directory> <file.json.gz>
#
# The first form writes <directory>/lease_<n>.itf.json; replay them with
#   RESEAL_MBT_LEASE_DIR=<directory> go test -run TestEngineFollowsTheLeaseModel ./managed/
# The second form packs such a directory into the file the test reads by
# default, managed/testdata/mbt/lease.json.gz.
set -eu

quint=${QUINT:-npx --yes @informalsystems/quint@0.35.1}

if [ "${1:-}" = "--pack" ]; then
  [ "$#" -eq 3 ] || { echo "usage: $0 --pack <directory> <file.json.gz>" >&2; exit 2; }
  node -e '
    const fs = require("fs"), zlib = require("zlib");
    const [dir, out] = process.argv.slice(1);
    const names = fs.readdirSync(dir).filter(f => f.endsWith(".itf.json")).sort();
    if (names.length === 0) { console.error("no traces in " + dir); process.exit(1); }
    const traces = names.map(f => ({states: JSON.parse(fs.readFileSync(dir + "/" + f)).states}));
    fs.writeFileSync(out, zlib.gzipSync(JSON.stringify(traces), {level: 9}));
    console.log(names.length + " traces packed into " + out);
  ' "$2" "$3"
  exit 0
fi

[ "$#" -ge 1 ] || { echo "usage: $0 <directory> [number of traces] [seed]" >&2; exit 2; }
dir=$1
count=${2:-200}
seed=${3:-}
mkdir -p "$dir"
# shellcheck disable=SC2086
$quint run spec/lease.qnt --main=leaseMVP --mbt --max-steps=30 \
  --max-samples="$count" --n-traces="$count" ${seed:+--seed="$seed"} \
  --out-itf="$dir/lease_{seq}.itf.json"
