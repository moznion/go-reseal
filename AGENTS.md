# Guide for coding agents

This document states the rules for changing this repository that are hard to
see in the code. `reseal` is a Go library that encrypts single values before
they are stored. A mistake can expose data or make it unreadable without any
visible error, so a change has to keep every promise of the library, also
those that no compiler error points to.

## Where things are

| Path | Content |
|---|---|
| `.` | Package `reseal`: scopes, the key ledger, deadlines, `Cipher` |
| `managed/` | An Engine that follows a key set store while it runs |
| `internal/sealed/` | The only code that builds and reads stored values |
| `internal/wasmabi/`, `wasm/` | The WebAssembly module for other languages |
| `contrib/awskms/`, `contrib/postgres/` | Optional parts, each a Go module of its own |
| `internal/mutate/` | Seeded bugs that check the tests |
| `spec/` | Quint models of the concurrent steps |

Before any change, read the [design principles](docs/DESIGN.md), which also
list what a change needs, and the [threat model](docs/SECURITY.md), which
states what is protected and on which assumptions. Then read the document of
the area: [design in detail](go-encryption-library-design.md),
[stored format](FORMAT.md),
[key set stores](docs/managed.md), [AWS KMS](docs/aws-kms.md),
[PostgreSQL](docs/postgresql.md), [WebAssembly](docs/wasm.md),
[duties of the operator](docs/operations.md), [tests](docs/testing.md).

## Rules

- **Keep the stored format.** Changed bytes or changed authenticated data make
  existing values unreadable. They need a new format version next to the
  present one.
- **Never generate `testdata/v1_vectors.json` again**, and never write vectors
  with this library: they show that it agrees with an independent
  implementation. When a vector fails, the code is wrong.
- **Add no dependency to the root module.** It imports the standard library
  only. What needs a driver or an SDK belongs in a module under `contrib/`.
- **Check the permission again after every wait.** The check immediately
  before the seal is not a duplicate of the one before the key is resolved.
  The same holds for other checks that look redundant: find out what they
  protect before removing one.
- **Count time from the start of a request**, not from its answer, for leases
  and for the period of a key.
- **Fail closed.** No fallback to another key, to plaintext or to an outdated
  permission.
- **Keep secrets out of errors and logs.** Encrypting, decrypting and
  refreshing do not pass on the text of an error of a `KeyProvider`, a store
  or KMS.
- **Use test-only keys** in tests, examples and documents.

## Checks

`go test ./...` in the root covers the root module only. Run these in every
module the change can affect: `.`, `contrib/awskms`, `contrib/postgres` and
`contrib/postgres/integration`. A change of the root module can affect all.

```sh
gofmt -l .
go vet ./...
go test -race ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 -checks all ./...
```

- The tests in `contrib/postgres/integration` skip what needs a database
  unless `RESEAL_TEST_POSTGRES_DSN` names a disposable PostgreSQL; with
  `RESEAL_REQUIRE_POSTGRES=1` they fail instead. `TestKMSEndpoint` in
  `contrib/awskms` needs `RESEAL_TEST_KMS_ENDPOINT`. Say in the pull request
  which tests were skipped.
- `GOOS=wasip1 GOARCH=wasm go vet ./wasm` checks the code of the WebAssembly
  module, which an ordinary build leaves out.
- `mise exec -- cccc --violations .` lists functions that are too complex.
  Split them; do not raise the thresholds in `cccc.toml`.

## What a change brings along

| A change of | Also needs |
|---|---|
| a promise of the library | a test that fails without it, and where a seeded bug can break it, an entry in `internal/mutate/mutations.json` |
| a source line that `mutations.json` quotes | the new text in that entry; the run fails when it does not find the text |
| the order of checks, waits and locks in an Engine or a `KeyProvider` | the model in `spec/` and the replay of its traces |
| behavior, an error or an option | the Go comment and every document that describes it |
| a failure that a fuzz target found | the input, committed under `testdata/fuzz/` of its package |

## Writing

- Code comments, documents, commit messages, issues and pull requests are in
  English.
- Documents and comments describe what holds now: no history, plans, ticket
  numbers or open questions.
- State a guarantee together with its conditions, and only when the code
  keeps it.
