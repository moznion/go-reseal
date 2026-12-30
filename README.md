# go-reseal

`reseal` encrypts byte strings per purpose and keeps old values readable
across key rotations. It converts one value at a time and is independent of
where the value is stored: database columns, caches, queues or files. The core depends only on the Go standard library (Go 1.25 or later).

> **Status: before the first release.** No version is tagged and the API
> can still change. The design and the code have not been reviewed by
> independent cryptographers. Have them reviewed before you protect data
> whose disclosure you cannot afford.

```sh
go get github.com/moznion/go-reseal
```

## Overview

| Piece | Role |
|---|---|
| `Scope` | What a value is for (`ID`) and which key set protects it (`KeyName`). Both are authenticated. |
| `KeyMetadata` | One ledger row: generation `Version` of key set `KeyName` is the real key `KeyID`. |
| `KeyProvider` | Returns the 32-byte key for a `KeyID`. |
| `Engine` | Built by `NewStatic` from the above. Never changes afterwards. |
| `Cipher` | An `Engine` bound to one `Scope` by `Engine.For`. |

`Engine` and `Cipher` offer the same four operations and run the same code:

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
| [docs/operations.md](docs/operations.md) | What the operator guarantees, deadlines, retiring and losing keys, outages |
| [docs/managed.md](docs/managed.md) | Key sets that are switched and revoked while processes run, a store on a database of your own, the rotation policy |
| [docs/postgresql.md](docs/postgresql.md) | Stores for key sets and wrapped keys on PostgreSQL |
| [docs/aws-kms.md](docs/aws-kms.md) | Real keys wrapped by AWS KMS |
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

// The Scope names the purpose and is bound to the record of the value.
scope, err := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}.BoundTo(tenantID, userID)
if err != nil {
	return err
}
email, err := engine.For(scope)
if err != nil {
	return err
}
ciphertext, err := email.Encrypt(ctx, []byte("alice@example.com"))
if err != nil {
	return err // nothing was sealed; ciphertext is nil
}
plaintext, err := email.Decrypt(ctx, ciphertext)
if err != nil {
	return err // plaintext is nil
}
```

Register each purpose in trusted application code and never take it from input
data. `ID` is independent of table and column names, so renaming the storage
location keeps values readable. To change `ID` or `KeyName`, decrypt with the
old `Scope` and encrypt with the new one.

An Engine refuses a `Scope` that `BoundTo` did not build, with
`ErrInvalidScope`; see "Binding a value to its record".

The library cannot be used with `GODEBUG=fips140=only`. XAES-256-GCM needs
AES-GCM with a nonce the standard library did not generate, which Go refuses
in that mode: every operation that needs a key fails with
`ErrKeyUnavailable`.

A key set without a `KeyCurrent` row is read-only: `Decrypt` works, `Encrypt`
and `Reencrypt` fail with `ErrKeyUnavailable`.

Runnable versions of the snippets on this page are in
[`example_test.go`](example_test.go).

## Switching the key

An `Engine` is immutable. A generation switch is a redeployment:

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
candidate, err := c.Reencrypt(ctx, stored)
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
| `ErrInvalidScope` | Malformed `ID` or `KeyName`, a `KeyName` not in the ledger, or a `Scope` that is not bound to a record where the Engine requires it. |
| `ErrInvalidFormat` | Unknown format version, or generation 0. |
| `ErrInvalidLength` | Plaintext above 1 MiB, or an impossible ciphertext length. |
| `ErrKeyUnavailable` | Read-only key set, unknown generation, decryption not allowed, the `KeyProvider` failed, or the process runs with `GODEBUG=fips140=only`. |
| `ErrEncryptionExpired` | The encryption deadline of the current key was reached. |
| `ErrAuthenticationFailed` | The value does not authenticate under this `Scope` and generation. |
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

Protected: disclosure of the stored data alone, and using a ciphertext under a
different `Scope`.

Not protected: plaintext length, the generation, swapping records within one
`Scope`, rolling a value back to an older ciphertext, and a compromised
application or key store.

### Binding a value to its record

With a `Scope.ID` that names only the purpose, whoever can write the
storage can copy the stored value of one record to another record of the
same purpose, and it decrypts there. An Engine therefore accepts only a
`Scope` that is bound to its record with `BoundTo`:

```go
purpose := reseal.Scope{ID: "account.email.v1", KeyName: "pii"}
scope, err := purpose.BoundTo(tenantID, userID)
stored, err := engine.Encrypt(ctx, scope, email)
```

The value then decrypts only under a `Scope` built from the same purpose
and the same parts in the same order; anywhere else `Decrypt` fails with
`ErrAuthenticationFailed`. `BoundTo` writes every part with its length
into the `Scope.ID`, so that `("ab", "c")` and `("a", "bc")` are
different records. Use identifiers that never change; the resulting ID is
at most 65535 bytes. The parts are authenticated, not stored: the reader
supplies them again.

A part may be empty when another one is not. `BoundTo` fails with
`ErrInvalidScope` when every part is empty: an identifier that was never
set would otherwise bind every such record of the purpose alike. It
cannot tell any other wrong identifier from a right one, so check the
identifiers of a record before they reach `BoundTo`.

An older stored value of the same record still decrypts. To detect a
roll-back, add a part that the storage cannot set back, such as a counter
of the record that is kept elsewhere.

`StaticConfig.Unbound` and `EngineConfig.Unbound` say what an Engine does
with a `Scope` that `BoundTo` did not build:

| Policy | Every operation with such a `Scope` |
|---|---|
| `RefuseUnbound` (the zero value) | fails with `ErrInvalidScope` |
| `AllowUnbound` | is allowed |

- `AllowUnbound` serves for values that belong to no record, and for
  callers that put the record into the `ID` themselves.
- A refused call asks for no key.

## License

[Apache-2.0](LICENSE).
