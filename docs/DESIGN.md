# Design principles

This document states the principles that the code of `reseal` follows, and
what each one means for a change. They put the
[product principles](PRODUCT.md) into practice.
[go-encryption-library-design.md](../go-encryption-library-design.md)
specifies the design in detail, and [FORMAT.md](../FORMAT.md) the stored bytes.

The errors this library has to avoid are hard to see: a value sealed with the
wrong key, after its deadline or for the wrong record looks like any other. So
the design prefers rules that hold by construction or are checked in one
place.

## Structure

```mermaid
flowchart TD
    awskms[contrib/awskms: real keys from KMS] -->|KeyProvider| core
    postgres[contrib/postgres: stores] -->|KeyMetadataStore| managed
    postgres --> core
    managed[managed: follows a store, leases] --> core[reseal: scopes, ledger, deadlines]
    managed --> sealed
    core --> sealed[internal/sealed: format and encryption]
    wasm[wasm: interface for other languages] --> core
    wasm --> sealed
```

An arrow points to what a package depends on. Nothing points the other way:
the core knows neither `managed` nor a database or cloud service.

## Principles

### Structure and interfaces

**1. Dependencies point to the core.** The core and `managed` import the
standard library only. What needs a driver or an SDK is a module of its own.

**2. One implementation of the format.** `internal/sealed` alone builds and
reads stored values, for both Engines and for the WebAssembly module. It does
not decide which key is used or when; its callers do.

**3. Small interfaces for what the user supplies.** `KeyProvider` and
`KeyMetadataStore` have one method each. Everything the library can check
about an answer is checked by the library, not left to the implementation.

### Stored values

**4. The format version decides everything after it.** A version has one
scheme and one encoding. A stored value cannot select an algorithm, so there
is nothing to negotiate or to downgrade.

**5. The context is authenticated, not stored.** The purpose, the key set,
the record and the header are authenticated with every value. Except for the
header they come from the application. Their encoding is injective: two
different contexts never give the same bytes, provided that no ID of a
purpose begins with `reseal/bound/v1:`, the prefix of bound values.

**6. A header is a hint until the value authenticates.** The generation
selects one row of the ledger and nothing else. When authentication fails, no
other key is tried.

### Keys and permissions

**7. History only grows.** A generation keeps its real key for good, its
number is never used again, and a Revision never goes back. What breaks this
is refused wherever it can be seen: in one ledger, between two states of an
Engine, and by the triggers of the database.

**8. Check again after every wait.** Resolving a key can take time, and a
permission can end meanwhile. The permission is checked before the key is
requested and once more immediately before the seal. In `managed`, the last
check and the seal hold the same lock, so no new state comes between them.

**9. Time counts from the question, not from the answer.** A lease and the
period of a key (its cache period, or `UseWithin` without a cache) begin
when the request starts, so a slow answer extends nothing. They end on the
monotonic or the wall clock, whichever comes first.

**10. A contradiction stops encryption.** When two states of a store cannot
both be true, `managed` does not choose one: it refuses to encrypt until a
newer state resolves the contradiction. A key that differs from the one its
real key ID sealed with before is refused for encryption.

**11. State is replaced, not changed.** The ledger of a `reseal.Engine` never
changes; what the Engine adds while it runs is a fingerprint of each key it
seals with, to refuse another key under the same real key ID. A
`managed.Engine` replaces the whole verified state of a key set at once, so
no check sees a mixture of two states. An operation can meet more than one
state in turn: `Reencrypt` may open under one and seal under the next.

### Behavior towards the caller

**12. All or nothing.** A failed operation on a value returns no result. A
`Refresh` works per key set: those that were confirmed are updated even when
it returns an error for another. The byte slices a caller passes in are
neither changed nor kept, and the caller owns what is returned. A context can
be used longer: a request that `contrib/awskms` shares among callers reads the
values of the context that started it, also after that call returned.

**13. Errors classify, and contain no secrets.** A caller distinguishes errors
by their class. Errors of a `KeyProvider`, a store or KMS can contain secrets,
so encrypting, decrypting and refreshing do not pass their text on. The
`OnError` hook of `contrib/awskms` receives the cause of a failed request.
`managed` has no such hook: a store that needs its failures known reports them
itself. Functions
that a caller uses directly on a store of `contrib/postgres` or on KMS, such
as `awskms.GenerateKey`, do return the cause, and the caller treats it as
confidential.

**14. No hidden work.** The core starts no goroutine. Background work in
`managed` is switched on by configuration and ends with `Close`. A request of
`contrib/awskms` runs in a goroutine of its own and ends with its time limit,
provided that the client and the function that reads the wrapped key obey
their context and `OnError` does not block.
Encrypting and decrypting never call the metadata store.

### Evidence

**15. Every promise has a check that fails without it.** Concurrent rules are
modeled in `spec/` and replayed against the code. The stored format is
compared with vectors made by an independent implementation. Seeded bugs show
that the tests notice a broken promise. [testing.md](testing.md) describes the
checks.

## What this means for a change

| A change that | Needs |
|---|---|
| alters the stored bytes | a new format version, a decoder for the earlier one and new test vectors |
| adds a dependency to the core or `managed` | another place: a module under `contrib` |
| adds a wait between a check and the seal | the check again after the wait |
| lets a check pass that used to fail | an explicit option with a name that can be searched for |
| removes a check that looks redundant | evidence that no other path depends on it, and that it is no second line of defense |
| adds a promise | a test that fails without it and, where a seeded bug can break it, an entry in `internal/mutate/mutations.json` |
