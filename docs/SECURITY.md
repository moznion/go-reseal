# Threat model

This document states what `reseal` protects, against whom, on which
assumptions, and what remains possible for an attacker. To report a
vulnerability, see the [security policy](../SECURITY.md).

Encryption of stored values moves the protection of many values to the
protection of a few keys. That helps only against attackers who reach the
values and not the keys, so the model separates the two.

## Overview

```mermaid
flowchart LR
    subgraph untrusted [Not trusted]
        store[(Stored values, backups, replicas)]
    end
    subgraph trusted [Trusted]
        app[Application process with reseal]
        ledger[(Key ledger or metadata store)]
        admin[Key administrator]
        kms[Source of the real keys, such as a KMS]
    end
    app <-->|stored values| store
    admin -->|generations, permissions| ledger
    admin -->|creates real keys| kms
    ledger -->|state| app
    kms -->|real keys| app
```

Everything that comes from the store of the values is treated as input of an
attacker. The ledger and the source of the keys are trusted to be honest, and
the ledger to answer with its current state, but neither is trusted to be
reachable.

## What is protected

| Asset | Protection |
|---|---|
| Plaintext | Secret from everyone without the real key |
| Binding of a value to its purpose, key set, record and generation | A value opens only where it was written for |
| Real keys | Never in plaintext in stored values, in the tables of `contrib/postgres` or in the errors of encrypting, decrypting and refreshing. The causes that `OnError` and [direct calls](DESIGN.md#behavior-towards-the-caller) to a store or KMS report come from elsewhere and are confidential |
| Permissions of a key | The last check before every seal finds the permission valid and the deadline not reached. [How long a withdrawn permission lasts](#how-long-a-withdrawn-permission-lasts) depends on the configuration |
| Readability of old values | No operation of the library replaces a key or reuses a generation. Whether the ledger does is [an assumption](#assumptions) |

## Assumptions

The protection ends where one of these does not hold:

- **The application process and its machine are trusted.** They hold real
  keys and plaintexts in memory.
- **Whoever writes the ledger controls the keys.** They decide which
  generations exist and what each may be used for.
- **Whoever writes the ledger never reuses a generation or gives it another
  key.** Otherwise old values become unreadable. `NewStatic` sees one ledger
  and not those of earlier deployments, a `managed.Engine` notices a
  contradiction with the states it read while it runs, and the triggers of
  `contrib/postgres` refuse such a change in its tables.
- **The metadata store answers with its current state**, not from a cache or a
  lagging replica. An Engine cannot tell an outdated answer that repeats the
  Revision it already has from a current one.
- **Real keys are 32 random bytes that no untrusted party chose or knows.**
  XAES-256-GCM is not key-committing: whoever knows two keys can build a value
  that opens under both.
- **The random number generator does not repeat its output.** Repeated nonces
  under one key reveal how plaintexts differ and permit forgeries. In the
  WebAssembly module the numbers come from the runtime, which has to be
  configured to supply those of the system.
- **The host of the WebAssembly module checks permissions and deadlines.** The
  module only seals and opens with the key it is given; see
  [wasm.md](wasm.md).
- **The wall clock is not set back.** The deadline of a generation is a
  wall-clock time.
- **The trigger functions in PostgreSQL have the `search_path` of the present
  schema files**, `pg_catalog, pg_temp`. A newer Go module does not change the
  functions of an existing database; see [postgresql.md](postgresql.md).
- **The Go standard library is correct** and kept up to date.
- **The application passes the right identifiers.** The library cannot tell
  that a value is written for the wrong record. The ID of a purpose does not
  begin with `reseal/bound/v1:`, which would let an unbound value pass for a
  bound one.

[operations.md](operations.md#what-the-operator-guarantees) lists what the
operator has to do to keep the assumptions about keys true.

## Attackers

### Access to the stored values

| The attacker | Cannot | Still can |
|---|---|---|
| reads the store, a backup or a replica | read a plaintext, or tell whether two values of the same length are equal | see the length and the generation of each value, and when it changes |
| writes the store | have a changed value, or one moved to another purpose, key set or record, decrypted: it is refused, with `ErrAuthenticationFailed` or, before the authentication, with the error for its format, its length or its key | delete a value, put back an older value of the same record, and exchange values of an `UnboundCipher` within one `Scope` |
| submits values and sees the result | obtain a plaintext that does not authenticate, or have another key tried | learn from different errors whether a generation exists and may decrypt, and cause a request to the `KeyProvider` for every value when it does not cache |

An application can close part of the last column: an identifier that the
store cannot set back detects an older value, one answer for every failure
hides the cause, and a `KeyProvider` that caches limits the requests.

### Access to the key management

| The attacker | Cannot | Still can |
|---|---|---|
| reads the metadata store | obtain a real key | see the key sets, the real key IDs, the permissions and the deadlines |
| reads the wrapped keys | obtain a real key without the permission to unwrap it | keep a copy that opens if that permission is ever obtained |
| cuts a process off from the metadata store or KMS | prolong a permission beyond the lease or the cache period | stop encryption and decryption when that time is over |
| presents an old state of the metadata store | have a running `managed.Engine` go back to an earlier Revision, or a new one go below `MinRevisions` | repeat the state the Engine already has, which extends its lease and hides a revocation for as long as it is repeated; have a starting Engine accept an old state: any at or above its `MinRevisions`, and every one with `NoMinRevisions` |
| is another role of the same PostgreSQL database, without write access to the tables and without the right to create objects in their schema | have a function, an operator, a table or a view of its own used by the stores instead of the real one | have SQL that the administrator writes use a table, a view, a function or an operator of its own, and so run its code with the privileges of the administrator, when it may create objects in a schema of the administrator's `search_path`; see [postgresql.md](postgresql.md) |
| writes the wrapped keys, without permissions of AWS KMS | have the wrapped key of one real key unwrapped as another one: the real key ID is bound to it | make keys unavailable by adding a wrapped key that does not open or is too large, which `WrappedKeyStore` of `contrib/postgres` then reads as the newest one; the earlier ones stay, as the triggers refuse to change or delete them |
| writes the wrapped keys and may use `kms:Encrypt`, `kms:GenerateDataKey` or `kms:ReEncrypt*` | | have a process use a real key the attacker knows, or one that belongs to another ID |

### Access to the process or its surroundings

| The attacker | Effect |
|---|---|
| reads the memory, a core dump or the swap space of the process | Obtains real keys and plaintexts. Not protected |
| measures the time of encryption on the same machine | Learns nothing from AES where Go uses the AES instructions of the processor, which run in constant time. Where it does not, because the processor has none or the build or the runtime settings turn them off, and in the WebAssembly module, the time can depend on the key |
| learned a real key | Reads every value of each generation that names the key, in every key set, backups included, and can forge values. A new generation keeps new values secret, but forged values of the old one are accepted in their place until the old one is `KeyDisabled` in every key set that names the key. `Reencrypt` accepts a forged value too and seals it under the new generation, where disabling the old one no longer stops it: only a comparison with a trusted source finds it |
| changes a release on its way to the user | The `go` command checks the module against the checksum database. Release files carry attestations. They show which module and version a file belongs to only when its name is compared with the one in the attestation; see [Releases](../SECURITY.md#releases) |

## How long a withdrawn permission lasts

| Configuration | A revocation takes effect |
|---|---|
| `reseal.Engine` | when every process runs with the new ledger |
| `managed.Engine` | when a `Refresh` applies the changed state. Until then the earlier permission holds, at the latest until the lease ends, unless the store confirms the earlier state again |
| `contrib/awskms`, when access to every configured KMS key is withdrawn | at the latest one cache period, or `UseWithin` without a cache, after AWS applies the change everywhere. Until then a request can still succeed and begin a new period |

The times of the Engines apply to the last check of the permission in each
operation. An encryption or decryption that passed it still finishes, however
long the process is suspended after it. In `managed.Engine` no new state is
applied between that check and the seal; a decryption can return its plaintext
after a `Refresh` has applied the revocation. The time of `contrib/awskms`
bounds how long a key is handed out: an operation that already received the key
still finishes with it. A revocation does not reach a plaintext or a key that
was copied out of the process. An immediate stop needs a block outside the
library, for example in the database.

## Outside the model

- Hiding lengths, generations, the number of values or access patterns
- Detecting that a value was deleted or replaced by an older one
- Protection from the key administrator, or from a compromised application or
  key management service
- Protection after a real key was disclosed
- Compliance with FIPS 140-3: the library works in the FIPS modes of Go, but
  derives the key of each value with code of its own
