# Operating go-reseal

This document says what the operator of an application that uses `reseal`
must keep true, and what the library does when a key is switched, taken
back, disclosed or out of reach. The library sees one key ledger, one
process and one value at a time. It cannot see earlier deployments, other
processes or your stores, so part of the protection rests on the rules
below.

| Situation | Read |
|---|---|
| Before the first deployment | [What the operator guarantees](#what-the-operator-guarantees), [Keys in memory](#keys-in-memory) |
| Planning the lifetime of a key | [Encryption deadline](#encryption-deadline), [Number of values under one key](#number-of-values-under-one-key) |
| Taking an old generation out of use | [Permissions and retirement](#permissions-and-retirement), [Before removing an old key](#before-removing-an-old-key) |
| A key became known to somebody else | [When a real key is disclosed](#when-a-real-key-is-disclosed) |
| A dependency is down | [What stops when a dependency fails](#what-stops-when-a-dependency-fails) |

## What the operator guarantees

- The mapping (`KeyName`, `Version`) → `KeyID` is append-only: no key is
  replaced, no retired version is reused. `NewStatic` validates one ledger but
  cannot compare it with earlier deployments.
- The same key material always has the same `KeyID`, also under another
  `KeyName`, and every real key is 32 bytes from a cryptographic random
  source. Generate every key anew, and never copy one: a switch to a
  generation with the same key replaces nothing, and a disclosed key has to
  be found under every `KeyID` it has. The library does not check this.
- A `KeyID` never comes with another key. An Engine refuses to seal with
  another key than the `KeyID` sealed with before (`ErrKeyUnavailable`). It
  compares fingerprints that it keeps in memory, so the check covers one
  Engine for as long as it lives, and no other process and no earlier run.
- Before a process begins to write, it decrypts a stored value of the
  current generation of each key set, once there is one. This finds a
  `KeyID` that comes with another key than in the process that wrote the
  value: `Decrypt` fails with `ErrAuthenticationFailed`. Otherwise the
  generation would hold values of two keys, and those of the wrong key are
  lost with it.
- `KeyProvider` returns the same key for the same ID and is safe for
  concurrent use. Nothing is encrypted or decrypted under a key of 32 zero
  bytes (`ErrKeyUnavailable`), which a provider returns when it reports no
  error for a key it did not find.
- Old ledgers, key IDs and recovery keys are kept together, and restoring
  from them is tested.

## Encryption deadline

`ExpiresAt` is required on the `KeyCurrent` row. From that instant on,
`Encrypt` and `Reencrypt` fail with `ErrEncryptionExpired`. `Decrypt` keeps
working until the generation is `KeyDisabled`, also in a process started
after the deadline.

The deadline is an absolute wall-clock instant. A monotonic clock reading in
`ExpiresAt`, as `time.Now().Add` produces, is dropped, so such a value behaves
like one loaded from configuration. A wall clock that is set back is not
detected.

The deadline is checked before the key is resolved and once more immediately
before sealing. The guarantee is that the deadline had not
been reached at that last check. The seal itself, returning the value and your
write to the store happen after it and are not bounded by the deadline.

## Number of values under one key

The nonces of XAES-256-GCM have 192 random bits, so the number of values
under one real key needs no limit, and the library does not count them.

## Permissions and retirement

The `Status` of a generation says what it may be used for: `KeyCurrent`
encrypts and decrypts, `KeyDecryptOnly` decrypts, and `KeyDisabled`, the
zero value, does neither. A permission that was taken back can be given
again:

| Change | Effect | Can it be undone? |
|---|---|---|
| Set `KeyDecryptOnly` | Nothing new is sealed with the generation. | Yes. |
| Set `KeyDisabled` | Values of the generation are not opened by Engines that have applied the change. | Yes: whoever may write the key ledger can set the status again. It revokes nothing from a process that already holds the key or the plaintext. |
| Destroy the real key | No value of the generation is opened again by anyone, once [every way to recover the key](#destroying-a-real-key) is gone. | No. |

A generation that must never be read again is retired for good only by
destroying its real key. In the store of a `managed.Engine` the row of the
generation stays either way: the Engine stops encryption when it is missing.
A static ledger can drop the row, but the `Version` is never reused.

## Before removing an old key

Dropping a generation from a static ledger, or setting it to `KeyDisabled` in
any ledger, makes every value of that generation unreadable (`ErrKeyUnavailable`). The library cannot see your stores, so
confirm all of the following first:

- Every store that holds values of the real key — all tables, columns, shards,
  queues and files, under every key set that aliases the key — has stopped
  writing the old generation and has no pending work.
- Every non-NULL value was authenticated and re-encrypted; no value of the old
  generation, unresolved conflict or unscanned range remains, replicas
  included.
- Backups and point-in-time recovery that still contain the old generation
  have the old key kept in isolated storage, and restoring them, re-encrypting
  and returning to service was tested.

Destroying key material is a separate, irreversible decision.

## Destroying a real key

A real key is destroyed only when no copy of it is left and nothing can
recover one. Deleting the newest wrapped key, or the KMS key it was wrapped
under, can be too little. Account for all of the following:

- **Every wrapped key of the real key, earlier ones included.** After a move
  from KMS key A to KMS key B, the wrapped key from before the move still
  gives the real key through A, also when B is deleted. The table of
  `contrib/postgres` keeps every earlier wrapped key and refuses to delete
  one: see [Wrapped real keys](postgresql.md#wrapped-real-keys).
- **Backups, replicas and point-in-time recovery** of the place that holds
  the wrapped keys.
- **KMS keys that can unwrap remaining copies.** For each wrapped copy
  that cannot be removed, identify every KMS key that can unwrap it.
  Before deleting those KMS keys, make sure any other real keys you need
  to keep are recoverable independently of them.
- **Plaintext copies**: processes that hold the key in memory or in a cache,
  core dumps and swap space, and every copy that was handed out or stored
  elsewhere.

## When a real key is disclosed

One real key encrypts every value of its generation, and an old generation
stays readable in backups, replicas and logs after the stored values were
encrypted again. When a real key is disclosed:

1. Switch to a new generation so that new values are sealed with a new real
   key.
2. When others could write the store, end their access first. Then compare
   existing values with a trusted source, such as a backup from before the
   disclosure, before calling `Reencrypt`, and pass it the same bytes that
   were compared: a value read again can have been replaced. Whoever knows
   the key and can write the store can also have forged values; `Reencrypt`
   accepts such a value like any other and seals it under the new
   generation, where disabling the old one no longer stops it. A value without
   a trusted source cannot be told from a forged one.
3. Encrypt every value again with `Reencrypt`.
4. Set the old generation to `KeyDisabled` in every key set that names the
   real key, since a status applies to its own key set only.
5. Treat every copy of the old stored values as disclosed.

## Keys in memory

A process holds its real keys in memory, and Go cannot erase them
reliably: the garbage collector and the cipher keep copies. Whoever reads
the memory of the process, a core dump or its swap space reads the keys.
Disable core dumps and swap for processes that hold real keys.

On processors without AES instructions (AES-NI, ARMv8 Crypto Extensions),
Go's AES does not run in constant time, and an attacker who measures the
timing on the same machine can learn about the key. Run on processors that
have them.

## What stops when a dependency fails

| What fails | What stops |
|---|---|
| The `KeyProvider` | Every operation that needs a key the provider does not return. |
| The metadata store of a `managed.Engine`, for longer than the lease | `Encrypt`, `Decrypt`, `NeedsRotation` and `Reencrypt` for the key sets whose lease ran out. |

The lease stops decryption too, so that a revocation takes effect in a
process that cannot reach the store. Choose the lease with both in mind:
how long a revoked key may still be used, and how long an outage of the
store the application must survive.
