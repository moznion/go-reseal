# Product principles

This document states what `reseal` is for, where its responsibility ends, and
the principles that decide what belongs in it. It is for people who change
the library and for people who consider using it.

Applications keep sensitive values for years in places that many people and
systems can read. Calling a cipher directly leaves the difficult parts to
each application: telling which key a value needs after several rotations,
keeping a value from being used in another place, and stopping the use of a
key in time. A mistake there exposes data or makes it unreadable, often
without any visible error. `reseal` takes these parts over for single values.

## Overview

The library converts one value at a time. Its Engines decide whether a key may
be used; people and systems outside decide everything that needs knowledge of
the stores and the organization. The WebAssembly module checks no permission
and no deadline: [its host does](wasm.md).

```mermaid
flowchart LR
    subgraph outside [Outside the library]
        admin[Key administrator: creates, switches, revokes and destroys keys]
        app[Application: stores values, detects conflicts, migrates]
    end
    subgraph reseal
        engine[Selects the key, checks the permission, seals and opens]
    end
    admin -->|ledger and real keys| engine
    app <-->|one value, its purpose and its record| engine
```

| Who | What they get |
|---|---|
| Application developer | Four operations on a value, and errors that say what went wrong |
| Key administrator | Deadlines, switches and revocations that the processes follow |
| Program in another language | A specified format and a WebAssembly module that reads and writes it |

## Principles

### 1. A stored value stays readable

Losing data is as serious as exposing it. Values outlive processes, releases
and keys, so:

- A new release reads the values of earlier ones. The format changes only
  with a new format version, and the earlier decoder is kept for a period of
  migration.
- The encryption deadline of a key never ends decryption.
- The library destroys no key. Where it stores wrapped keys, it only adds
  them.

### 2. The safe way is the ordinary way

A caller who follows the shortest path gets the protection, and giving it up
takes an explicit step that can be found in the code:

- `Engine.For` needs the names that identify a record. Values without a
  record need `Engine.ForUnbound`.
- `managed.NewEngine` needs the lowest Revision it may accept. Giving that
  check up needs `NoMinRevisions`.
- The zero value of a key status permits nothing.
- The caller chooses neither the nonce nor the scheme.

### 3. Refuse instead of guessing

When the library cannot establish that an operation is permitted, the
operation fails. There is no fallback to another key, to plaintext or to a
permission whose time is over. Availability is given up for this on purpose: a
process that follows a store and cannot confirm its permissions stops when its
lease ends.

### 4. Independent of the store

A value is a byte string that fits into a database column, a cache, a queue
or a file. The library neither reads nor writes the places where values are
kept, and the name of a place is not part of a value.

### 5. Pay only for what is used

The core needs the standard library and nothing else. Following a ledger at
runtime, PostgreSQL and AWS KMS are optional, and each of them can be
replaced by an implementation of the user.

### 6. People decide about keys

The library enforces the decisions of the key administrator and reports what
they need to know. It does not switch, retire or destroy a key by itself,
because it cannot see every store, backup and process that depends on it.

### 7. State the limits

What the library does not protect, and what the operator has to keep true, is
documented as plainly as what it does protect. A limit that is found is
written down.

## What the library does not do

| Not offered | Who does it |
|---|---|
| Finding stored values and encrypting them again | The application, with `NeedsRotation` and `Reencrypt` |
| Detecting concurrent updates of a stored value | The application and its store |
| Searching or comparing encrypted values | Nobody: equal plaintexts give different stored values |
| Values above 1 MiB, or streams | Another tool |
| Choosing among encryption schemes | Nobody: a format version has one scheme |
| Deciding who may read a value | The application |
| Automatic retirement and destruction of keys | The key administrator |

## Related documents

- [DESIGN.md](DESIGN.md): the principles of the design that follow from these
- [SECURITY.md](SECURITY.md): the threat model
- [operations.md](operations.md): what the operator has to keep true
