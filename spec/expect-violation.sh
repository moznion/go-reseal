#!/usr/bin/env bash
# Runs `quint verify` on a model that is expected to violate an invariant and
# succeeds only when the checker reports a counterexample whose final state
# matches a pattern. A tool failure (parse error, missing Java, crash, timeout)
# or a run without a violation fails.
#
# usage: spec/expect-violation.sh <main module> <invariant> <state pattern>
# SPEC selects the model file (default spec/seal.qnt).
set -u

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <main module> <invariant> <state pattern>" >&2
  exit 2
fi
main=$1
invariant=$2
pattern=$3
spec=${SPEC:-spec/seal.qnt}
quint=${QUINT:-npx --yes @informalsystems/quint@0.35.1}

out=$($quint verify "$spec" --main="$main" --invariant="$invariant" --max-steps="${MAX_STEPS:-20}" 2>&1)
status=$?
printf '%s\n' "$out"

if [ "$status" -eq 0 ]; then
  echo "FAIL: $main satisfies $invariant, but a counterexample was expected" >&2
  exit 1
fi
if ! grep -qF '[violation]' <<<"$out" || ! grep -qF 'found a counterexample' <<<"$out"; then
  echo "FAIL: quint exited with $status without reporting a counterexample (tool failure)" >&2
  exit 1
fi
if ! grep -qE "$pattern" <<<"$out"; then
  echo "FAIL: the counterexample does not match '$pattern'" >&2
  exit 1
fi
echo "OK: $main violates $invariant as expected"
