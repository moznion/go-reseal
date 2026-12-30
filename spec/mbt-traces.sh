#!/usr/bin/env bash
# Writes runs of a Quint model as traces for the model-based tests in
# managed/ (mbt_*_test.go).
#
# usage: spec/mbt-traces.sh <model> <directory> [number of traces] [seed]
#        spec/mbt-traces.sh --pack <model> <directory> <file.json.gz>
#
# <model> is lease (spec/lease.qnt, for managed.Engine), budget
# (spec/budget.qnt, for managed.UsageBudget), or joined or joined2
# (spec/managed.qnt with one and with two key sets, for Engines with their
# UsageBudgets).
#
# The first form writes <directory>/<model>_<n>.itf.json; replay them with
#   RESEAL_MBT_DIR=<directory> go test -run 'FollowsThe.*Model' ./managed/
# The second form packs the traces of a model in such a directory into the
# file the tests read by default, managed/testdata/mbt/<model>.json.gz.
set -eu

quint=${QUINT:-npx --yes @informalsystems/quint@0.35.1}

if [ "${1:-}" = "--pack" ]; then
  [ "$#" -eq 4 ] || { echo "usage: $0 --pack <model> <directory> <file.json.gz>" >&2; exit 2; }
  node -e '
    const fs = require("fs"), zlib = require("zlib");
    const [model, dir, out] = process.argv.slice(1);
    const names = fs.readdirSync(dir).filter(f => f.startsWith(model + "_") && f.endsWith(".itf.json")).sort();
    if (names.length === 0) { console.error("no traces of " + model + " in " + dir); process.exit(1); }
    const traces = names.map(f => ({states: JSON.parse(fs.readFileSync(dir + "/" + f)).states}));
    fs.writeFileSync(out, zlib.gzipSync(JSON.stringify(traces), {level: 9}));
    console.log(names.length + " traces packed into " + out);
  ' "$2" "$3" "$4"
  exit 0
fi

[ "$#" -ge 2 ] || { echo "usage: $0 <model> <directory> [number of traces] [seed]" >&2; exit 2; }
model=$1
dir=$2
count=${3:-200}
seed=${4:-}
step=step
spec=$model
steps=30
case "$model" in
  lease) main=leaseMVP ;;
  joined) spec=managed main=managedLarge step=walk steps=60 ;;
  joined2) spec=managed main=managedTwoSetsLarge step=walk steps=60 ;;
  # walk takes the steps that are always possible less often than step.
  budget) main=budgetMVP step=walk ;;
  *) echo "unknown model: $model" >&2; exit 2 ;;
esac
mkdir -p "$dir"
# shellcheck disable=SC2086
$quint run "spec/$spec.qnt" --main="$main" --step="$step" --mbt --max-steps="$steps" \
  --max-samples="$count" --n-traces="$count" ${seed:+--seed="$seed"} \
  --out-itf="$dir/${model}_{seq}.itf.json"
