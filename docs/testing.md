# Testing go-reseal

This document describes how the promises of this repository are checked,
and how to run the checks. It is for people who change the code. A mistake
in this library can expose data or make it unreadable without any visible
error, so besides example-based tests there are fuzz targets, models of the
steps that run at the same time, and seeded bugs that test the tests.

## Overview

| Check | Finds |
|---|---|
| `go test -race ./...` | broken behaviour of one module, data races |
| Test vectors | a stored format or a scheme that differs from its definition |
| BoringCrypto build | code that works only with the AES of the standard library |
| WebAssembly module | an interface that differs from its specification, a module that does not run |
| PostgreSQL and a KMS emulator | statements, triggers and requests that the real service handles in another way than the stand-in of the tests |
| Fuzz targets | inputs and orders of steps nobody thought of |
| Quint models in `spec/` | an order of concurrent steps that breaks a rule of the design |
| Replay of model traces | code that differs from its model |
| Linearizability | results that no order of the calls explains |
| Mutations | violations of the library's guarantees that the tests fail to detect |
| Static analysis | code that `gofmt`, `go vet`, `staticcheck` or `golangci-lint` reports, dependencies with a known vulnerability (`govulncheck`) |
| Complexity gate | functions that are too complex to review with confidence |

```sh
go test -race ./...
go test -run '^$' -fuzz FuzzDecoder -fuzztime 30s .
npx @informalsystems/quint run spec/seal.qnt --main=sealMVP --invariant=safety
mise exec -- npx @informalsystems/quint verify spec/seal.qnt --main=sealMVP --invariant=safety --max-steps=20
```

## BoringCrypto build

A program built with `GOEXPERIMENT=boringcrypto` gets another AES
implementation from the standard library, and with it another path through
the code. CI runs the tests of the root module in such a build, and checks
that it reads the values of a normal build and the other way round. The
build needs Linux on amd64 or arm64 and cgo; elsewhere, use a container:

```sh
docker run --rm -v "$PWD":/src:ro -w /src -e GOEXPERIMENT=boringcrypto golang go test ./...
```

## Test vectors

`testdata/v1_vectors.json` holds ciphertexts, of values with and without a
record, produced independently of this implementation
(`testdata/gen_vectors.rb`). From the first release on they
are compatibility data: keep them, add new ones per release, and never
generate them again. They never come from this code. All keys in this
repository are test-only.

The tests of `internal/sealed` decrypt all of them. Two have a key of 32 zero
bytes, which the Engines and the WebAssembly module refuse: the tests of
those check that they refuse these two and decrypt the others.

## WebAssembly module

The logic behind the exports is in `internal/wasmabi` and is tested by
`go test`. CI also builds the module and runs it in Node.js through the
wrapper `wasm/reseal.mjs`, with the test vectors. The `Release` workflow
runs the same tests on the file it publishes:

```sh
wasm/build.sh /tmp/reseal.wasm
RESEAL_WASM=/tmp/reseal.wasm node --test wasm/reseal.test.mjs
```

## Fuzz targets

CI fuzzes every target for 30 seconds per run. `.github/workflows/fuzz.yml`
fuzzes them daily for 10 minutes each, keeps the corpus on the `fuzz-corpus`
branch, and opens an issue labelled `fuzz-failure` when a target fails.

Two targets read their input as a list of steps and check after every step
what must hold in all states. `FuzzEngineStates` in `managed` drives an
Engine with two key sets that share their real keys through Revisions,
refreshes with stale, partial, failing, slow and contradicting answers,
time, restarts and a provider that fails; it checks among others that a
value is sealed only with the current generation of the applied Revision,
within its lease and its deadline.
`FuzzProviderStates` in `contrib/awskms` drives a Provider through
requests, callers that give up, time, `Purge`, `Forget`, a failing KMS and
withdrawn keys, and checks that no key is answered after its cache period
and that a request whose caller gave up leaves its result.

## Models

The models are written in [Quint](https://quint-lang.org).

`spec/seal.qnt` is a model of the steps
between the first check of the deadline, the wait for the key, the last
check and the seal, with several writers. It checks that nothing is sealed
at or after the deadline.

`spec/lease.qnt` models `managed.Engine` with its store: Revisions, slow,
failed and outdated answers, and a writer that waits between its check and
its seal. It checks that nothing is sealed under a replaced or revoked state
or after the lease, that a contradicting state is never applied and stops
encryption, and that the applied Revision never goes back. Four variants
that drop one rule each must violate a property.

`spec/managed.qnt` adds the key provider and a second process: two
processes, each with its own Engine, write one key set with two real keys.
It checks that a value is sealed with the real key of the state it is
sealed under, also when the key set switches to the other real key while a
writer waits for its key, and the rules of the lease. The TLC model checker
explores every reachable state of a small size (`--backend=tlc`), and a
simulation covers a larger one. Variants that drop one rule each must
violate a property.

Further sizes of the same model add what the environment may do, one
assumption at a time: two key sets that share the real keys, a wall clock
that is set back, and an encryption deadline that is reached. They check in
addition that a lease ends although the wall clock went back, and that
nothing is sealed when the wall clock is at or after the deadline, also when
the deadline passes while a writer waits for its key. One size has both the
deadline and the clock that is set back. The model does not contain a store
whose Revisions go back, or the time for which a provider gives out a key;
`spec/keyperiod.qnt` covers the last.

`spec/keyperiod.qnt` models a provider that gives out a real key for a
period after a key management service allowed it, as `contrib/awskms` does:
requests, answers that arrive late, the key in memory and its withdrawal.
It checks that the key is not given out a period or more after it was
withdrawn; a variant that uses late answers, and one whose period counts
from the answer, must violate that.

`quint verify` runs the Apalache model checker and needs Java; `mise.toml`
pins Java and Node for it. The module `sealWithoutRecheck` omits the deadline
check before the seal. `spec/expect-violation.sh` checks that it violates
`noLateSeal` and fails when the checker stops for any other reason.

## Replay of model traces

The code is tested against the lease model and the joined model (model-based
testing). Quint writes runs of a model as traces; a test makes the code take
the same steps, with everything around it under the test's control, and
compares what the code holds with the state of the model after every step.
`TestEngineFollowsTheLeaseModel` replays the lease model on a
`managed.Engine`. `TestEnginesFollowTheJoinedModel` replays the joined
model, with one and with two key sets, on two Engines: it holds a writer
where the model's writer can be interrupted, while it resolves its key and
between the key and the seal, and checks in addition that `Encrypt` refuses
where the model's process may not begin to write. The sizes of the joined
model with a wall clock that is set back or with an encryption deadline that
is reached are not replayed.
`go test` replays the traces in `managed/testdata/mbt`; CI writes new ones
on every run. To write and replay your own:

```sh
spec/mbt-traces.sh lease /tmp/traces 2000
spec/mbt-traces.sh joined /tmp/traces 500
spec/mbt-traces.sh joined2 /tmp/traces 500
RESEAL_MBT_DIR=/tmp/traces go test -run 'Follows?The.*Model' ./managed/
```

## Linearizability

Calls that run at the same time are checked for linearizability:
`internal/lincheck` records when each call started and returned and
searches for one order of the calls, each at some instant of its duration,
in which a sequential description gives every call its result.
`TestEncryptAndRefreshAreLinearizable` checks a `managed.Engine` whose key
set is switched and revoked while callers encrypt and refresh.

## Mutations

`internal/mutate` checks the tests themselves: `mutations.json` lists bugs
that each break one promise of the library, such as a value that is not
authenticated or a check that is skipped. `.github/workflows/mutation.yml`
seeds them one at a time, for the core and `managed`, for `contrib/awskms` and
for the stores of `contrib/postgres` on a PostgreSQL. A bug counts as found
when a test fails on it; the tests of `internal/mutate` itself do not count,
because they fail on every change of such a text. The run fails when the tests
pass with a bug in place, when the text of a bug is no longer in the source,
when the changed source does not compile, when `go test` fails without a
failing test, or when the tests a bug selects do not pass on the unchanged
source:

```sh
go run ./internal/mutate -module .
```

## Complexity

[`cccc`](https://github.com/moznion/cccc) measures the cognitive and the
cyclomatic complexity of every Go function in all modules, except in
`_test.go` files. CI fails when a function is over one of the two thresholds
in `cccc.toml`. Split such a function; do not raise the threshold.

```sh
mise exec -- cccc --violations .        # what CI runs: lists the functions over a threshold
mise exec -- cccc --top-cognitive 10 .  # the most complex functions
```

## PostgreSQL

The tests in `contrib/postgres/integration` run the stores and their triggers
on a PostgreSQL, alone and under a `managed.Engine`. Each test works in a
schema of its own. Without `RESEAL_TEST_POSTGRES_DSN` they are skipped, unless
`RESEAL_REQUIRE_POSTGRES` is set, as in CI: then they fail. To run them:

```sh
docker run --rm -p 127.0.0.1:5432:5432 -e POSTGRES_PASSWORD=test postgres:16
cd contrib/postgres/integration   # in another terminal
RESEAL_TEST_POSTGRES_DSN='postgres://postgres:test@127.0.0.1:5432/postgres?sslmode=disable' go test ./...
```

## AWS KMS

The tests call no AWS service. `TestKMSEndpoint` checks what the package
expects of KMS (the binding to the encryption context and to the KMS key,
`ReEncrypt`, a disabled KMS key) against an emulator, [Floci](https://floci.io/),
in CI. It has not run against AWS itself. To run it:
`docker run --rm -p 127.0.0.1:4566:4566 floci/floci`, then
`RESEAL_TEST_KMS_ENDPOINT=http://127.0.0.1:4566 go test ./...` in
`contrib/awskms`.

## Benchmarks

`BenchmarkEncrypt` and `BenchmarkDecrypt` measure a `Cipher` with values of
32 bytes to 1 MiB; `BenchmarkEncryptParallel` and `BenchmarkDecryptParallel`
measure 32-byte values from several goroutines. The key provider answers from
memory, so the results contain the work the Engine repeats for every call but
not the time a real provider takes. CI does not run them.

```sh
go test -run '^$' -bench 'Encrypt|Decrypt' -count 10 .
go test -run '^$' -bench Parallel -cpu 1,4,8 .
```

Measure on the platform the service runs on: `Encrypt` reads a random nonce
from the operating system for every value, and its cost, above all in
parallel, differs between systems.
