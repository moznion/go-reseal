# go-reseal

`reseal` encrypts byte strings per purpose and keeps old values readable
across key rotations. It converts one value at a time and is independent of
where the value is stored: database columns, caches, queues or files. The core depends only on the Go standard library (Go 1.25 or later).

> **Status: before the first release.** No version is tagged and the API
> can still change.

```sh
go get github.com/moznion/go-reseal
```

The modules under `contrib/` require the root module at `v0.0.0`, a version
that does not exist, so `go get` refuses them until your module replaces it:

```sh
go mod edit -replace github.com/moznion/go-reseal@v0.0.0=github.com/moznion/go-reseal@main
go get github.com/moznion/go-reseal/contrib/awskms@main   # or contrib/postgres
```

## Overview

| Piece | Role |
|---|---|
| `Scope` | What a value is for (`ID`) and which key set protects it (`KeyName`). Both are authenticated. |
| `KeyMetadata` | One ledger row: generation `Version` of key set `KeyName` is the real key `KeyID`. |
| `KeyProvider` | Returns the 32-byte key for a `KeyID`. |
| `Engine` | Built by `NewStatic` from the above. Its ledger never changes afterwards. |
| `Cipher` | The values of one purpose, built by `Engine.For`. Every value is bound to its record. |
| `UnboundCipher` | Values that belong to no record, built by `Engine.ForUnbound`. |

Both Ciphers offer the same four operations:

| Operation | Behaviour |
|---|---|
| `Encrypt` | Seals with the current generation and a fresh random nonce. |
| `Decrypt` | Authenticates with the key of the generation named in the header. Never falls back to another key or to plaintext. |
| `NeedsRotation` | Reports whether the header names a readable generation other than the current one. Does not authenticate. |
| `Reencrypt` | Authenticates, then seals again with the current generation, also when the input is already current. |

A plaintext is at most 1 MiB. An empty plaintext is valid and decrypts to an
empty, non-nil slice. All methods are safe for concurrent use, do not modify
or retain their inputs, and return no partial result on failure.

### Documentation

| Document | Content |
|---|---|
| [docs/PRODUCT.md](docs/PRODUCT.md) | What the library is for, its principles and what it leaves to others |
| [docs/DESIGN.md](docs/DESIGN.md) | The principles the code follows |
| [docs/SECURITY.md](docs/SECURITY.md) | The threat model: what is protected, against whom, on which assumptions |
| [docs/operations.md](docs/operations.md) | What the operator guarantees, deadlines, retiring and losing keys, outages |
| [docs/managed.md](docs/managed.md) | Key sets that are switched and revoked while processes run, a store on a database of your own, the rotation policy |
| [docs/postgresql.md](docs/postgresql.md) | Stores for key sets and wrapped keys on PostgreSQL |
| [docs/aws-kms.md](docs/aws-kms.md) | Real keys wrapped by AWS KMS |
| [docs/wasm.md](docs/wasm.md) | The WebAssembly module, which reads and writes the values from other languages |
| [docs/testing.md](docs/testing.md) | How the repository is tested |
| [FORMAT.md](FORMAT.md) | The stored format, byte by byte |
| [go-encryption-library-design.md](go-encryption-library-design.md) | The design and its reasons |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability |

The protection rests on rules the library cannot check. Read [What the
operator guarantees](docs/operations.md#what-the-operator-guarantees) before
the first deployment.

## Minimal configuration

```go
engine, err := reseal.NewStatic(reseal.StaticConfig{
	Metadata: []reseal.KeyMetadata{{
		KeyName: "pii", KeyID: "pii-key-001", Version: 1,
		Status:    reseal.KeyCurrent,
		ExpiresAt: encryptionDeadline, // required for an encryption key
	}},
	Keys: keys, // your KeyProvider
})
if err != nil {
	return err
}

// Once per purpose: what the values are for, their key set, and the names of
// the identifiers that make up a record.
email, err := engine.For(reseal.Scope{ID: "account.email.v1", KeyName: "pii"}, "tenant", "user")
if err != nil {
	return err
}

// For every value: the identifiers of its record, by name.
ciphertext, err := email.Encrypt(ctx, []byte("alice@example.com"), reseal.ID("tenant", tenantID), reseal.ID("user", userID))
if err != nil {
	return err // nothing was sealed; ciphertext is nil
}
plaintext, err := email.Decrypt(ctx, ciphertext, reseal.ID("tenant", tenantID), reseal.ID("user", userID))
if err != nil {
	return err // plaintext is nil
}
```

Register each purpose in trusted application code and never take it from input
data. `ID` is independent of table and column names, so renaming the storage
location keeps values readable. To change `ID` or `KeyName`, decrypt with the
old `Scope` and encrypt with the new one.

A call that does not give every named identifier exactly once fails with
`ErrInvalidScope`; see
[Binding a value to its record](#binding-a-value-to-its-record).

The library works with `GODEBUG=fips140=on` and `GODEBUG=fips140=only`. This
is not a claim of FIPS 140-3 compliance: the library derives the key of each
value with AES-CMAC code of its own, outside the Go Cryptographic Module.

It also works in programs built with `GOEXPERIMENT=boringcrypto`. Programs
built with and without it read each other's values.

A key set without a `KeyCurrent` row is read-only: `Decrypt` works, `Encrypt`,
`Reencrypt` and `NeedsRotation` fail with `ErrKeyUnavailable`.

Runnable versions of the snippets on this page are in
[`example_test.go`](example_test.go).

## Switching the key

The ledger of an `Engine` is immutable. A generation switch is a redeployment:

1. Add the new generation as `KeyDecryptOnly` and deploy it to **every** reader.
2. Stop the old writers and drain their in-flight work, transactions and
   delayed writes.
3. Rebuild the `Engine` and every `Cipher` with the new generation as the
   `KeyCurrent` row and the old one as `KeyDecryptOnly`, then resume writes.
   A `Cipher` created earlier keeps using the `Engine` it came from.
4. Migrate stored values. The application scans its store and, for each value,
   calls `NeedsRotation` and `Reencrypt`, then writes the result back with
   its own conflict detection.

```go
need, err := c.NeedsRotation(ctx, stored)
if err != nil {
	return err
}
if !need {
	return nil
}
candidate, err := c.Reencrypt(ctx, stored, reseal.ID("tenant", tenantID), reseal.ID("user", userID))
if err != nil {
	return err // candidate is nil; keep the stored value and do not write
}
// Write candidate only if the record still holds stored (compare-and-swap).
return store.Replace(ctx, id, stored, candidate)
```

Receive the result in a separate variable. On any error — a failed
authentication, a reached deadline, a cancelled context — the result is nil,
and assigning it to the variable that holds the stored value would lose that
value. The input slice itself is never modified.

`NeedsRotation` only reads the unauthenticated header; `false` does not prove
that a value is genuine. `Reencrypt` always authenticates.

The current generation has an encryption deadline, `ExpiresAt`. From that
instant on, `Encrypt` and `Reencrypt` fail with `ErrEncryptionExpired`;
`Decrypt` goes on. Plan the switch before the deadline.

Before you remove an old generation from the ledger or destroy its key, go
through [the conditions for it](docs/operations.md#before-removing-an-old-key):
afterwards its values cannot be read again.

`managed.Engine` follows a switch without a redeployment: see
[docs/managed.md](docs/managed.md).

## Stored format v1

| Bytes | Content |
|---|---|
| `[0:1]` | Format version, `0x01` |
| `[1:5]` | Key generation, unsigned 32-bit big endian, `0` reserved |
| `[5:29]` | Nonce, 192 random bits |
| `[29:]` | Ciphertext, 16-byte tag |

The scheme is XAES-256-GCM, and a ciphertext is 45 bytes longer than its
plaintext. Maintenance jobs may select rotation candidates by the generation
in `[1:5]`. `Scope.ID`, `Scope.KeyName` and the header are authenticated as
additional data.

[FORMAT.md](FORMAT.md) is the reference for the format: the exact byte rules,
the additional authenticated data and the fixed test vectors.

## Errors

Classify errors with `errors.Is`:

| Error | Meaning |
|---|---|
| `ErrInvalidConfig` | `NewStatic` rejected the configuration. |
| `ErrInvalidScope` | Malformed `ID` or `KeyName`, a `KeyName` not in the ledger, names for `Engine.For` that are missing, empty or repeated, or a record whose identifiers are all empty, malformed or not exactly those the `Cipher` takes. |
| `ErrInvalidFormat` | Unknown format version, or generation 0. |
| `ErrInvalidLength` | Plaintext above 1 MiB, or an impossible ciphertext length. |
| `ErrKeyUnavailable` | Read-only key set, unknown generation, decryption not allowed, or the `KeyProvider` failed, returned a key of 32 zero bytes or, for encryption, another key than the `KeyID` sealed with before. |
| `ErrEncryptionExpired` | The encryption deadline of the current key was reached. |
| `ErrAuthenticationFailed` | The value does not authenticate under this `Scope`, record and generation. |
| `context.Canceled`, `context.DeadlineExceeded` | The context ended. |

Errors returned by your `KeyProvider` may contain secrets, so they are never
wrapped or quoted. Log them inside the provider if you need the cause.

Do not pass the errors of `Decrypt` and `Reencrypt` on to a party you do
not trust. Their class and text tell whether a generation exists, whether
it may decrypt and whether the value authenticated; answer such a party
the same way for every failure.

`Decrypt` and `Reencrypt` call the `KeyProvider` before the value is
authenticated. A provider that asks a remote service should cache its
keys: otherwise whoever can submit stored values causes one request to
that service per value.

## What is and is not protected

Protected: disclosure of the stored data alone, and using a ciphertext for
another purpose, key set or record.

Not protected: plaintext length, the generation, swapping the values of an
`UnboundCipher` within one `Scope`, rolling a value back to an older ciphertext, and a compromised
application or key store.

Two properties of XAES-256-GCM put conditions on its use:

- **It is not nonce misuse-resistant.** The library generates every nonce
  itself and accepts none from the caller, so its uniqueness rests on the
  system's random number generator. If a nonce repeats under one real
  key, for example because a cloned virtual machine repeats its random
  bytes, whoever reads both values learns how their plaintexts differ and
  can forge values with that nonce.
- **It is not key-committing.** Whoever knows two keys can build one
  ciphertext that authenticates under both, with different plaintexts. The
  library selects one key by the generation and never tries another, but it
  cannot tell where a key came from. Do not let a `KeyProvider` return keys
  that a party you do not trust chose or knows.

### Binding a value to its record

If only the purpose were authenticated, whoever can write the storage could
copy the stored value of one record to another record of the same purpose,
and it would decrypt there. `Engine.For` therefore takes the names of the
identifiers that make up a record, and every call takes a value for each:

```go
email, err := engine.For(purpose, "tenant", "user")
stored, err := email.Encrypt(ctx, plaintext, reseal.ID("tenant", tenantID), reseal.ID("user", userID))
```

The value then decrypts only for the same purpose and the same identifiers;
anywhere else `Decrypt` fails with `ErrAuthenticationFailed`. Every
identifier is authenticated with its length, so that `("ab", "c")` and
`("a", "bc")` are different records. Use identifiers that never change; with
the purpose, the lengths and a fixed prefix they are at most 65535 bytes. They are
authenticated, not stored: the reader supplies them again.

- A call may give the identifiers in any order. One that leaves out a name,
  repeats one or has an unknown one fails with `ErrInvalidScope`.
- Never reorder, add or remove the names given to `Engine.For` once values
  are stored. The values are bound in that order: after a reordering every
  call is still accepted, but `Decrypt` fails with `ErrAuthenticationFailed`
  for the values stored before.
- The names appear in errors and are not part of the stored value. A name can
  be changed, in `Engine.For` and in every call at the same time.
- A value given under the wrong name, as in `reseal.ID("tenant", userID)`,
  cannot be noticed when it is written. Keep the calls of one purpose in one
  place, in functions that take a type of its own for each identifier.
- An identifier may be empty when another one is not. When all are empty the
  call fails with `ErrInvalidScope`: an identifier that was never set would
  otherwise bind every such record alike. No other wrong identifier is
  noticed, so check the identifiers of a record before the call.
- `NeedsRotation` takes no record: it reads the header only, and could not
  tell whether the value belongs to the record.
- `Scope.BoundTo` returns the `Scope` a `Cipher` builds for a record.
  [FORMAT.md](FORMAT.md#record-binding) defines its encoding, for a reader in
  another language.

An older stored value of the same record still decrypts. To detect a
roll-back, add an identifier that the storage cannot set back, such as a
counter of the record that is kept elsewhere.

Values that belong to no record, such as one secret of a whole service, need
`Engine.ForUnbound`. Its `UnboundCipher` uses the `Scope` as it is and takes
no record, so its values can be exchanged with each other within one
`Scope`. A `Cipher` never falls back to it. Search the code for `ForUnbound`
to find every purpose without this protection.

## License

[Apache-2.0](LICENSE).
