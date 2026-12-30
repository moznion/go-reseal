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
| `KeyProvider` | Returns the 32-byte key for a `KeyID`. A `RevocableKeyProvider` also tells the Engine, immediately before a seal, whether the key is still allowed. |
| `StaticConfig.Consume` | Grants one usage slot of a real key before each encryption. It receives a `UsageRequest` with the key ID and its declared limit. |
| `Engine` | Built by `NewStatic` from the above. Never changes afterwards. |
| `Cipher` | An `Engine` bound to one `Scope` by `Engine.For`. |

`Engine` and `Cipher` offer the same four operations and run the same code:

| Operation | Behaviour | Usage slot |
|---|---|---|
| `Encrypt` | Seals with the current generation and a fresh random nonce. | 1 (*) |
| `Decrypt` | Authenticates with the key of the generation named in the header. Never falls back to another key or to plaintext. | 0 |
| `NeedsRotation` | Reports whether the header names a readable generation other than the current one. Does not authenticate. | 0 |
| `Reencrypt` | Authenticates, then seals again with the current generation, also when the input is already current. | 1 (*) |

(*) None when the generation declares no limit; see "Usage limit".

A plaintext is at most 1 MiB. An empty plaintext is valid and decrypts to an
empty, non-nil slice. All methods are safe for concurrent use, do not modify
or retain their inputs, and return no partial result on failure.

## Minimal configuration

```go
engine, err := reseal.NewStatic(reseal.StaticConfig{
	Metadata: []reseal.KeyMetadata{{
		KeyName: "pii", KeyID: "pii-key-001", Version: 1,
		CanEncrypt: true, CanDecrypt: true,
		ExpiresAt:      encryptionDeadline, // required for an encryption key
		MaxEncryptions: 1_000_000_000,      // optional, at most 2^32
	}},
	Keys:    keys,    // your KeyProvider
	Consume: consume, // your usage budget, see "Usage limit"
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

A key set without a `CanEncrypt` row is read-only: `Decrypt` works, `Encrypt`
and `Reencrypt` fail with `ErrKeyUnavailable`. A fully read-only configuration
needs no `Consume`, and neither does a ledger without a limit.

Runnable versions of the snippets on this page are in
[`example_test.go`](example_test.go).

## Switching the key

An `Engine` is immutable. A generation switch is a redeployment:

1. Add the new generation as decrypt-only and deploy it to **every** reader.
2. Stop the old writers and drain their in-flight work, transactions and
   delayed writes.
3. Rebuild the `Engine` and every `Cipher` with the new generation as the
   `CanEncrypt` row and the old one as decrypt-only, then resume writes.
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

Receive the result in a separate variable. On any error — a refused usage
slot, a failed authentication, a reached deadline, a cancelled context — the
result is nil, and assigning it to the variable that holds the stored value
would lose that value. The input slice itself is never modified.

`NeedsRotation` only reads the unauthenticated header; `false` does not prove
that a value is genuine. `Reencrypt` always authenticates.

### Before removing an old key

Dropping a generation from the ledger makes every value of that generation
unreadable (`ErrKeyUnavailable`). The library cannot see your stores, so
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

## Encryption deadline

`ExpiresAt` is required on the `CanEncrypt` row. From that instant on,
`Encrypt` and `Reencrypt` fail with `ErrEncryptionExpired`. `Decrypt` keeps
working while `CanDecrypt` is set, also in a process started after the
deadline.

The deadline is an absolute wall-clock instant. A monotonic clock reading in
`ExpiresAt`, as `time.Now().Add` produces, is dropped, so such a value behaves
like one loaded from configuration. A wall clock that is set back is not
detected.

The deadline is checked before the key is resolved, before `Consume` and once
more immediately before sealing. The guarantee is that the deadline had not
been reached at that last check. The seal itself, returning the value and your
write to the store happen after it and are not bounded by the deadline.

## Usage limit

Values are sealed with XAES-256-GCM. Its nonces have 192 random bits, so the
number of values under one real key needs no limit, and a row may leave
`MaxEncryptions` 0. The `Engine` then calls `Consume` for no encryption of
that generation, and a ledger of such rows needs no `Consume` and no usage
allocator. In the key set stores of `contrib/postgres`, `contrib/mysql` and
`contrib/sqlite` such a row has `NULL` in `max_encryptions`.

The rest of this section is about rows that declare a limit all the same. It
counts over every process, key set alias, restart and migration batch that
uses the real key.

Declare the limit of each encryption key in `KeyMetadata.MaxEncryptions`
(at most 2^32). `NewStatic` rejects a value above 2^32 and different values
for the same `KeyID`. A row with `CanEncrypt` and `MaxEncryptions` 0 declares
that the key has no limit, so it is rejected next to a row of the same `KeyID`
that declares one, also when the latter only decrypts. A row without
`CanEncrypt` may leave it 0. A `managed.Engine` applies the same rule to its
key sets, at the start and on every refresh.

The limit of a real key never changes, also not to none or from none: for
another limit, switch to a new real key. A `managed.Engine` refuses a state
that changes a limit it applied before, also after an interval in which the
key only decrypted. It keeps the limits in memory. Across restarts, and
between deployments of a static ledger, the administrator of the ledger or
the key set store preserves them. The `Engine` does not count: the number of
slots that `Consume` grants for the key over its whole life must stay within
the declared limit.

The `Engine` calls `Consume(ctx, UsageRequest{KeyID, MaxEncryptions})`
exactly once immediately before each seal of a generation that declares a
limit, and not for any other. `MaxEncryptions` is the declared
limit of the key, so your implementation can compare it with the limit in its
own durable ledger and refuse the slot when they disagree. If it returns an error, nothing is sealed (`ErrUsageDenied`). A granted
slot is never given back — not when the deadline or the context ends while
`Consume` waits, and not when your SQL statement fails afterwards.

The library ships no `Consume` implementation. The in-memory counters in the
tests and examples exist for tests only. In production you guarantee:

- A finite allotment per real key is recorded in a durable ledger **before**
  the process starts, and is handed to exactly one process, once.
- Leftover slots are discarded at exit. A restart with the same start-up
  settings must not bring slots back; a crash must not cause redistribution.
- Every writer of the same real key draws on the same allotment source.
- Without such a guarantee — for example an environment variable holding a
  remaining count, or a counter that can be recreated — the key is not used
  for writing. Automatically restarted or horizontally scaled writers need an
  external allocator.

### Sharing a real key between processes

The optional package `managed` supplies `Consume` for writers that share real
keys. `managed.UsageBudget` takes slots from a `managed.UsageAllocator` in
blocks, hands them out from memory, and requests the next block in the
background before they run out:

```go
budget, err := managed.NewUsageBudget(managed.UsageBudgetConfig{
	Allocator:         allocator, // durable, shared by every writer of the key
	BlockSize:         10000,
	PrefetchThreshold: 0.1,
	AllocateTimeout:   5 * time.Second,
})
if err != nil {
	return err
}
defer budget.Close()

engine, err := reseal.NewStatic(reseal.StaticConfig{
	Metadata: ledger, Keys: keys, Consume: budget.Consume,
})
```

- The allocator is the durable record. It counts a block in full when it
  grants it, so the encryptions performed never exceed the slots recorded,
  and the slots recorded never exceed the limit of the key.
- The allocator grants only when the `MaxEncryptions` the ledger declares
  equals the limit on its record. The budget binds the key to the limit of
  its first grant; an Engine whose ledger declares another limit for the
  same key is refused, also while slots are in memory.
- Slots left in memory when a process ends are lost. A block of 10,000 used
  3,000 times still counts as 10,000.
- When the allocator fails, the budget keeps using the slots it already
  holds, backs off, and refuses encryption once they are gone. Its errors
  never contain what the allocator reported; log the cause in the allocator.
- `AllocateTimeout` is the deadline for accepting an answer. A block granted
  after it is discarded and stays counted. The allocator must return when
  its context ends.
- `Retire(keyID)` stops the use of a key in the process: waiting callers
  return at once, and a block that arrives afterwards is discarded.
- `Close` returns only after every allocator call has ended.

An allocator must keep its record durable and never roll it back, and every
writer of a real key must use the same one. `managed` itself ships none.

The separate module `github.com/moznion/go-reseal/contrib/postgres` provides
one on PostgreSQL through `database/sql`:

```go
allocator, err := postgres.NewAllocator(usageDB) // a small pool of its own
```

Create the table from `postgres.Schema` once, and one row per real key before
the key is enabled for writing, with the same limit the ledger declares. Each
allocation runs in a short transaction of its own and counts only after its
commit succeeded.

- The module requires Go 1.25 or later, as the core and `managed` do.
- Triggers refuse to lower `allocated`, to change the key ID or the limit
  of a row, to delete a row and to truncate the table: a record that goes
  back hands out slots twice, and a limit that is raised allows more
  encryptions than the key was created for. They guard against mistakes,
  not against a role that may drop them. Run the allocator only in a
  component that is trusted with the record, and give no other role write
  access to the table.
- `allocator.CheckAccount(ctx)` fails when a trigger is missing or
  disabled, and when the role of the connection can remove the triggers:
  a superuser, the owner of the table or of a trigger function, or a role
  with the `TRIGGER` privilege. Call it when the component starts. The
  allocator needs `SELECT` and `UPDATE` on the table and nothing else.
- Every connection of every writer must resolve `encryption_key_usage` to
  the same table. Name the schema with the option `postgres.InSchema`
  (`postgres.NewAllocator(db, postgres.InSchema("reseal"))`, likewise
  for the key set store and the wrapped keys): the statements then do not
  depend on the `search_path`, and no temporary table stands in for the
  table. Without the option, pin one schema as the `search_path` in the
  connection settings so that it also holds after a reconnect.
- A temporary table comes before every schema of the `search_path`. The
  allocator grants nothing when the name resolves to a temporary or an
  unlogged table. Revoke `TEMPORARY` on the database from its role.
- Its errors can contain connection details. `managed.UsageBudget` does not
  pass them on; log them where the allocator runs.
- Every allocation commits with `synchronous_commit` set for its
  transaction, so that the commit waits for the disk and for the
  synchronous standbys whatever the role or the session sets. A server
  with `fsync` off is refused with `ErrNotDurable`, one in recovery with
  `ErrNotPrimary`. Whether the server has synchronous standbys is not
  visible to the allocator.
- After a fail-over or a restore that may have lost committed allocations,
  stop encrypting with the affected real keys and switch to new ones. An
  allocator that finds the record of a key below what it saw committed
  grants nothing more for that key (`ErrRecordWentBack`); a process that
  starts afterwards cannot notice. The MySQL and SQLite allocators do the
  same.

The module `github.com/moznion/go-reseal/contrib/mysql` provides the same
on MySQL (InnoDB, MySQL 8.0.16 or later):

```go
allocator, err := mysql.NewAllocator(usageDB) // a small pool of its own
```

Run the statements of `mysql.Schema` in order, once, and create one row
per real key as above. The notes on the PostgreSQL allocator apply, with these differences:

- Key IDs are stored as bytes in `VARBINARY(255)`: they are compared
  exactly, and an ID longer than 255 bytes is refused.
- Every connection of every writer must use the same table. Name the
  database with the option `mysql.InDatabase`
  (`mysql.NewAllocator(db, mysql.InDatabase("reseal"))`, likewise for the
  key set store and the wrapped keys). Without the option, name the
  default database in the DSN so that it also holds after a reconnect.
- A temporary table of a session is found before the permanent table,
  with or without a database in the name. Each call asks the server what
  the name resolves to on its connection and fails with
  `ErrUnusableTable` unless that is a permanent InnoDB table.
- Connect to the source server, never to a replica. The allocator refuses
  a server that reports `read_only`, `super_read_only` or
  `innodb_read_only`.
- The allocator refuses a server that does not write every commit through
  to disk (`ErrNotDurable`): `innodb_flush_log_at_trx_commit` must be 1,
  and `sync_binlog` must be 1 while the binary log is on. How the replicas
  follow is not visible to it.
- `TRUNCATE` fires no trigger. Give no account the `DROP` privilege on
  the table. `allocator.CheckAccount(ctx)` fails when the account of the
  connection holds `DROP`, `ALTER` or `TRIGGER` on the table, on its
  database or on every database, and when a role is active.
- A `COMMIT` that was sent does not end with the request's context. Set
  `readTimeout` in the DSN, so that a server that stops answering does
  not hold the request for as long as the connection lives.
- A lock wait that timed out is an error of the one request. The allocator
  does not repeat it; `managed.UsageBudget` asks again after its back-off.

For the processes of one host, the module
`github.com/moznion/go-reseal/contrib/sqlite` provides an allocator on a
SQLite file. It has no dependency and works with any SQLite driver:

```go
usageDB, err := sql.Open("sqlite", "file:/var/lib/app/encryption_usage.db?mode=rw")
allocator, err := sqlite.NewAllocator(ctx, sqlite.Config{
	DB:         usageDB,
	Path:       "/var/lib/app/encryption_usage.db",
	OtherFiles: []string{"/var/lib/app/application.db"},
})
```

- The usage record lives in a file of its own. The allocator refuses a file
  that is also a database of the application (also through a link), an
  in-memory database and a connection with another database attached.
- It never creates the file, the table or a row. Create them once with the
  statements of `sqlite.Schema`, run in order; a missing or replaced file is an error, because a record
  that starts again from zero would hand out slots twice.
- Every process on the host that uses a real key must open the same file.
  When several hosts or containers share a real key, use an allocator on a
  shared database.
- Triggers refuse to lower `allocated`, to change the key ID or the limit
  of a row, to delete a row and to insert a row for a key that has one,
  also with `OR REPLACE`.
- Each allocation sets `synchronous` to `EXTRA` and `fullfsync` to `ON`
  and runs in a `BEGIN IMMEDIATE` transaction on one connection. With
  `FULL`, a loss of power right after a commit can bring a deleted journal
  back and undo the commit.
- Open the file with SQLite's file locking. With `nolock=1` in the DSN,
  processes overwrite each other's allocations, and the allocator cannot
  see that setting. Set a busy timeout in the
  DSN; a busy file is an error of the one request, and
  `managed.UsageBudget` asks again after its back-off.
- The connection must keep its journal on disk: with a `journal_mode` other
  than `DELETE`, `TRUNCATE`, `PERSIST` or `WAL` the Allocator grants
  nothing.

## Key sets from a metadata store

`managed.Engine` offers the four operations of `reseal.Engine` on key sets
whose state it reads from a `managed.KeyMetadataStore`, so that a switch of
the current generation needs no restart:

```go
engine, err := managed.NewEngine(ctx, managed.EngineConfig{
	Store:         store, // where the administrator maintains the key sets
	Keys:          keys,
	Consume:       budget.Consume,
	KeyNames:      []string{"pii"},
	LeaseDuration: 120 * time.Second,
	LoadTimeout:   5 * time.Second,
	PollInterval:  30 * time.Second,
	// The Revision each key set had reached in the last run, or 1 for a
	// key set that was never read; see "Revisions across restarts".
	MinRevisions: map[string]uint64{"pii": lastRevision},
})
if err != nil {
	return err
}
defer engine.Close()
```

### Revisions across restarts

An Engine remembers the Revisions it has seen only while it runs. A process
that starts after the store was restored to an older state would accept
that state, with the generations and permissions of that time.
`NewEngine` therefore requires in `MinRevisions`, for every key set of
`KeyNames`, the lowest Revision the Engine accepts:

- Keep the Revision that `Status` reports in a place a restore of the store
  does not set back, and pass it at the next start. A store below it is
  refused: `NewEngine` fails with `ErrStoreUnavailable`.
- Pass 1 for a key set that no process has read yet.
- `NoMinRevisions: true` accepts every Revision at the start and gives the
  check up. `NewEngine` fails with `ErrInvalidConfig` when a key set has no
  entry and `NoMinRevisions` is not set, and when both are given.

- The store returns, per key set, a `Revision` and the rows of the ledger.
  The administrator increases the `Revision` with every change, including
  a roll-back and a revocation, and never lets it go back.
- `Refresh` applies a higher `Revision` at once: from then on nothing is
  sealed under the previous state, also by calls that were waiting for a key
  or a usage slot. A lower `Revision` is never applied.
- Each state has a lease of `LeaseDuration`, counted from the start of the
  `Refresh` that confirmed it. When no `Refresh` succeeds in that time,
  encryption and decryption fail with `managed.ErrLeaseExpired`, whatever
  usage slots are left. A failed, late or outdated answer extends nothing.
- An answer that leaves out a key set extends the lease of the key sets it
  contains and of no other; `Refresh` then returns an error.
- A state that contradicts the applied one is not applied, and encryption
  for that key set stops until a still higher `Revision` arrives without a
  contradiction. That is the applied `Revision` with other content, or a
  higher `Revision` in which a known generation is missing or names
  another real key. A generation keeps its real key and stays in its key
  set; to retire it, clear both of its permissions.
- A state whose lease has already run out when the answer arrives — a slow
  store, or a short lease set by the administrator — is not a confirmation:
  `Refresh` and `NewEngine` return an error.
- With a `PollInterval` the Engine calls `Refresh` in the background. Each
  wait is 90% to 100% of the interval, so that processes started together do
  not all ask at once. After a failure it tries again sooner, from 100 ms
  doubling up to the interval. When a lease is shorter than that — the store
  can shorten it — the Engine refreshes `LoadTimeout` before the lease ends,
  also when a `Refresh` by the caller shortened it meanwhile. With `PollInterval` 0 the caller calls
  `Refresh`. `Close` stops the polling, ends a load in flight and makes
  every later operation fail with `managed.ErrClosed`; a call that is
  waiting for a key or a usage slot fails the same way when its wait ends.
- With a `Notifier` (a `managed.KeyNotifier`, for example on PostgreSQL
  `LISTEN`) the polling also refreshes 50 to 100 ms after a notification, so
  a switch does not wait for the next poll. Notifications bring a refresh
  forward at most once per second: on PostgreSQL every role of the database
  may send on the channel, and a stream of notifications must not become a
  stream of loads. A notification never puts a
  poll off: the refresh starts when the planned poll was due at the latest.
  While the store fails, notifications do not bring the next refresh
  forward: it starts when the back-off ends, or earlier when a `Refresh`
  of the program succeeded meanwhile and a lease would otherwise end
  first. A notification only makes the
  Engine ask the store: it applies no state and extends no lease, and when
  notifications are lost or stop, polling and the leases work as without
  them. A `Notifier` requires a `PollInterval`.
  The separate module
  `github.com/moznion/go-reseal/contrib/postgres/pgxnotifier` provides one: run
  `postgres.NotifySchema` once after `postgres.KeySetSchema`, and pass
  `pgxnotifier.New(pgxnotifier.Config{Connect: ...})` with a function that
  opens a `*pgx.Conn` to the primary. It uses one connection per Engine,
  and the notifications carry no payload. Only `pgxnotifier` requires
  pgx/v5; `contrib/postgres` itself works with any driver, and with another one a `managed.KeyNotifier` can listen on
  `postgres.NotifyChannel`.
- A switch reaches a process with its next successful `Refresh`. Until
  then it keeps sealing with the previous generation, for at most the rest
  of its lease. A revocation that must take effect at once needs a block
  outside the library, for example in the database.
- Encrypting and decrypting never call the store. The stored format is the
  one of the core: values written by either Engine are read by the other.

`Load` must return a current, consistent read of the place where the state
is maintained, not a cache or a lagging replica. `managed` itself ships no
store. The module `github.com/moznion/go-reseal/contrib/postgres` provides
one on PostgreSQL:

```go
store, err := postgres.NewKeyStore(db) // connected to the primary
```

Create the tables from `postgres.KeySetSchema` once. The administrator
keeps one row per key set in `encryption_key_sets` and one row per
generation in `encryption_key_versions`; the store only reads them, with
one statement per `Load`.

- Triggers increase the revision of a key set with every change of its rows
  and refuse to lower it, to change the real key of a
  generation and to delete a generation or a key set. To retire a generation, clear its
  permissions.
- To switch the current generation, clear `can_encrypt` of the old row and
  set it on the new one in one transaction. To change a key set only if
  nobody else changed it, begin that transaction with
  `UPDATE encryption_key_sets SET revision = revision + 1 WHERE key_name = $1 AND revision = $2`
  and go on only when it updated a row.
- An answer from a database in recovery, such as a standby, is refused. A
  logical replica, and a server that was promoted while the primary still
  runs, answer like a primary: keep both out of the store's connection
  settings.
- The store returns no key set when a table name resolves to a temporary
  or an unlogged table.
- Give the store's role `SELECT` on the two tables and nothing else, and
  write access to the administrator's role only.
- After a restore of the database to an older state, give every key set a
  revision above the highest one the writers have seen. A process that
  starts after the restore has seen nothing: pass the lowest revision it
  may accept as `EngineConfig.MinRevisions`, from a place the restore does
  not set back, and `NewEngine` refuses an older state. If the restore also
  set back `encryption_key_usage`, slots that were already handed out are
  no longer recorded, and no revision brings them back: stop encrypting with
  the affected real keys and switch to new ones before writing resumes, as
  after any loss of committed allocations.

The module `github.com/moznion/go-reseal/contrib/mysql` provides the same
store on MySQL:

```go
store, err := mysql.NewKeyStore(db) // a pool used for nothing else, connected to the source server
```

Run the statements of `mysql.KeySetSchema` in order, once. The tables, the
triggers and the administrator's procedure are those of the PostgreSQL
store, with these differences:

- Key set names and key IDs are stored as bytes and limited to 255 bytes.
  `expires_at` is a `DATETIME(6)` in UTC.
- The store refuses a server that reports `read_only`, `super_read_only` or
  `innodb_read_only`. Run every replica with `read_only` on: a writable
  replica cannot be told from the source.
- The store reads in a read-only `READ COMMITTED` transaction of its own,
  so that it neither reuses the snapshot of a transaction left open on the
  connection nor runs at an isolation level set for the next transaction.
  It refuses a connection without autocommit and a connection with the
  isolation level `READ UNCOMMITTED`.
- `TRUNCATE` fires no trigger. Give the administrator's account no `DROP`
  privilege on either table; the foreign key protects
  `encryption_key_sets` only while `foreign_key_checks` is on.

For the processes of one host, the module
`github.com/moznion/go-reseal/contrib/sqlite` provides a store on a SQLite
file:

```go
store, err := sqlite.NewKeyStore(db) // a pool used for nothing else
```

Run the statements of `sqlite.KeySetSchema` in order, once, in the usage
file or in another file of its own. The rules are those of the PostgreSQL
store, with these differences:

- `expires_at` is an integer: microseconds since 1970-01-01 00:00:00 UTC.
- The triggers do not depend on `foreign_keys` or `recursive_triggers` of
  the administrator's connection. A key set is inserted once, and a
  statement with `OR REPLACE` that would give a generation another real key,
  or delete the current generation, is refused.
- The store refuses a connection with `PRAGMA read_uncommitted` on, whether
  or not the connection uses a shared cache. In shared-cache mode it would
  read a switch that another connection of the process has not committed.
  `Load` reads the setting with a `PRAGMA` statement on the connection that
  then reads the key sets.
- When instances with files of their own use the same real key, keep the
  key sets and the usage record in a shared database instead.

## Real keys wrapped by AWS KMS

The separate module `github.com/moznion/go-reseal/contrib/awskms` provides a
`KeyProvider` whose real keys are wrapped by AWS KMS. Only the wrapped key
is stored; a process obtains the real key from KMS and holds it in memory
for a limited time. The stored format and the limits of an Engine do not
change.

```go
// Once per real key, by the administrator: KMS creates the key and returns
// it wrapped. Store the result where the processes can read it.
wrapped, err := awskms.GenerateKey(ctx, awskms.GenerateConfig{
	Client: kmsClient, KMSKeyID: "alias/reseal", KeyID: "pii-key-001",
})

// In every process.
keys, err := awskms.NewProvider(awskms.Config{
	Client: kmsClient, KMSKeyID: "alias/reseal",
	Wrapped: func(ctx context.Context, keyID string) ([]byte, error) {
		return loadWrappedKey(ctx, keyID) // from your store
	},
})
// Pass keys as StaticConfig.Keys or managed.EngineConfig.Keys.
```

- KMS is called once per real key and cache period (`CacheDuration`, 5
  minutes by default), not once per value. Callers that need the same key
  at the same time share one request. With the cache off (a negative
  `CacheDuration`) every call asks KMS, and a key is used within
  `UseWithin` (10 seconds by default) of its request: an encryption that
  waits longer for its usage slot asks KMS again before it seals.
- A wrapped key is bound to its real key ID and to the KMS key: KMS refuses
  one that is presented for another real key ID. The binding is the
  encryption context `reseal:key_id`, which appears in CloudTrail; pairs of
  your own can be added with `Context`.
- Disabling the KMS key or removing `kms:Decrypt` stops every process
  within the cache period. A process does not use a key beyond it. The
  period counts from before the request to KMS, and an answer that arrives
  after it is not used. An encryption that waits for its usage slot beyond
  the period is not sealed with the key from before the wait: the Engine
  asks the Provider immediately before the seal and starts over with a new
  request to KMS. For a Provider without a cache the period is
  `UseWithin`, 10 seconds by default: it refuses an answer of KMS that
  took longer, and an encryption that waited longer asks KMS again before
  it seals.
- A key leaves the Provider's memory when its cache period ends, also when
  nobody asks for it again. `MaxKeys` limits how many keys are held,
  `Forget` erases the key of a retired real key, and `Purge` all of
  them. Copies that were handed to an Engine are not reached, and Go does
  not promise to overwrite freed memory.
- The wrapped key is the only copy of the real key. Keep it for as long as
  a value encrypted with it must be readable.
- The real keys do not change when the KMS key does, so no value is
  encrypted again. Rotation of a KMS key by KMS, automatic or on demand,
  needs nothing: the KMS key keeps its ID and its earlier key material. To
  move to another KMS key, start every process with the new one as
  `KMSKeyID` and the old one in `PreviousKMSKeyIDs`, replace every wrapped
  key by the result of `awskms.RewrapKey`, and then remove the old one
  from the configuration.
- While both KMS keys are configured, a process asks with the new one
  first and with the old one when that does not unwrap the key, whatever
  KMS answered. A new KMS key that a process cannot use yet therefore does
  not take the keys of the old one away.
- A process needs `kms:Decrypt` on the KMS key; the administrator needs
  `kms:GenerateDataKeyWithoutPlaintext`, and for `RewrapKey`
  `kms:ReEncryptFrom` on the old and `kms:ReEncryptTo` on the new KMS key.
- Give `kms:GenerateDataKey`, `kms:Encrypt`, `kms:ReEncrypt*` and write
  access to the wrapped keys to the administrator only: whoever holds them
  can store a real key they know, or bind an existing one to another real
  key ID. A key policy condition on
  `kms:EncryptionContext:reseal:key_id` limits a principal to the real
  keys it serves.
- Do not log response bodies of the KMS client
  (`aws.LogResponseWithBody`): the response of `kms:Decrypt` contains the
  real key.
- A value is readable only while both the wrapped key and the KMS key
  exist. Back the wrapped keys up with the data. To take the keys away,
  disable the KMS key; schedule its deletion only when no value under it
  has to be read again, because a deleted KMS key cannot be restored.
- The tests call no AWS service. `TestKMSEndpoint` checks what the package
  expects of KMS (the binding to the encryption context and to the KMS key,
  `ReEncrypt`, a disabled KMS key) against an emulator, [Floci](https://floci.io/),
  in CI. It has not run against AWS itself. To run it:
  `docker run --rm -p 127.0.0.1:4566:4566 floci/floci`, then
  `RESEAL_TEST_KMS_ENDPOINT=http://127.0.0.1:4566 go test ./...` in
  `contrib/awskms`.
- Failures are reported as `awskms.ErrUnavailable` without the error of
  AWS, which `Config.OnError` receives.

## Rotation policy

`managed.RotationPolicy` tells the key administrator's job when the current
real key of a key set needs a successor. It only judges: the job creates
the key, distributes it and publishes the new generation through the store.

```go
policy := managed.RotationPolicy{
	MaxAge:            90 * 24 * time.Hour,
	MaxEncryptions:    1_000_000_000,
	PrepareWithin:     7 * 24 * time.Hour, // what the switch takes
	TargetGenerations: 3,
}
decision, err := policy.Evaluate(managed.RotationState{
	ActivatedAt: activatedAt, // first enabled for writing; never moves
	Allocated:   allocated,   // slots handed out by the allocator
	PeakRate:    1000,        // slots per second, at peak
	Generations: 4,
	Now:         time.Now(),
})
```

- `RotationStop`: the deadline has come or every slot was handed out;
  switch at once. The two reasons differ in what writers still do:
  - `RotationAgeReached`: every Engine refuses to encrypt.
  - `RotationUsageReached`: the allocator hands out no more slots, but a
    writer still encrypts with the slots it reserved before, while the key
    and the lease are valid. `RotationStop` revokes none of them.
- `RotationPrepare`: the deadline, or the exhaustion of the slots at
  `PeakRate`, is within `PrepareWithin`. At 1000 per second a key of 10^9
  lasts about 11.6 days, far less than 90 days.
- `MigrationDue` reports more generations than the target. It asks for
  re-encryption of old values and never holds back a new generation.
- Use the allocator's record and its rate, not the number of encryptions:
  slots lost at restarts are gone too.
- `policy.Generation` returns the ledger row of a new generation with the
  policy's deadline and limit.
- A policy may leave `MaxEncryptions` 0. Then only the deadline is judged: `Allocated` and
  `PeakRate` are not read, and no decision names the usage as a reason.
- A state that cannot be true, such as more slots handed out than the
  policy allows, is an error: treat the key as not usable until the records
  and the policy agree.

## Wrapped real keys in the database

When a key management service wraps the real keys, as with
`contrib/awskms`, the wrapped keys must be stored somewhere. Where is the
user's choice. `contrib/postgres`, `contrib/mysql` and `contrib/sqlite`
each provide one ready place, a `WrappedKeyStore` on the table of
`WrappedKeySchema`:

```go
store, err := postgres.NewWrappedKeyStore(db)

err = store.Add(ctx, "pii-key-001", wrapped)             // the administrator, once per real key
err = store.Replace(ctx, "pii-key-001", wrapped, again)  // after wrapping the same key again
wrapped, err = store.Load(ctx, "pii-key-001")            // every process: the newest one
```

- `Load` has the signature a provider of real keys reads wrapped keys with,
  so `store.Load` is passed as it is. Any other function with that
  signature replaces it: the store is not required.
- A wrapped key is the only copy of its real key, so the table only
  grows. `Add` stores the first wrapped key of a real key ID, and
  `Replace` adds the same key wrapped again as the newest one, given the
  wrapped key that is the newest now. Every earlier wrapped key stays, and
  the table refuses every UPDATE and DELETE.
- The store does not interpret the bytes and needs no key management
  service. A wrapped key is useless without the service that unwraps it,
  so it may live in the same database as the data and be read from a
  replica.
- `Add` and `Replace` run in a transaction of their own and report success
  only after its commit, whatever the autocommit setting of the connection.
  `Load` returns committed wrapped keys only: the stores for SQLite and
  MySQL refuse a connection that reads uncommitted rows
  (`PRAGMA read_uncommitted`, `READ UNCOMMITTED`). A provider that cached a
  real key whose wrapped key was then rolled back would write values that
  nothing can read later.
- Back the table up before the first value is encrypted with a new real
  key, and keep the backups as long as the data. A database that is
  restored to a state from before an `Add` no longer has that wrapped key,
  and the values of its real key cannot be read again.
- When a replacement does not unwrap, the earlier wrapped key is still in
  the table: insert it again as the next `wrapping` of its real key.

## Identities of real keys

The usage limit is counted per real key ID. A key that is handed out under
two real key IDs has two counts and seals more values than either allows.
An Engine notices that for the keys it sealed with itself. A
`managed.KeyIdentityStore` in `EngineConfig.Identities` records the pairs
for every process that shares it:

```go
identities, err := postgres.NewIdentityStore(db) // the table of postgres.IdentitySchema
engine, err := managed.NewEngine(ctx, managed.EngineConfig{
	// ...
	Identities: identities,
})
```

`contrib/postgres`, `contrib/mysql` and `contrib/sqlite` each provide an
`IdentityStore` with its schema.

- Before a real key ID seals for the first time in an Engine, the Engine
  claims the pair of the ID and the key's fingerprint in the store. The
  store records a pair once and never changes or deletes it. A claim that
  contradicts the record, a store that fails and a store that does not
  answer within `LoadTimeout` all end the call with `ErrKeyUnavailable`,
  before a usage slot is taken. Decrypting does not ask the store.
- An Engine remembers a pair the store confirmed and does not ask again,
  so the stores of `contrib/postgres` and `contrib/mysql` confirm a pair
  only after its commit, in a transaction of their own, on a server that
  writes the commit through to disk. The PostgreSQL store makes its commit
  wait for the disk whatever `synchronous_commit` the session sets and
  refuses a server with `fsync` off; the MySQL store refuses a server on
  which `innodb_flush_log_at_trx_commit` or `sync_binlog` is not 1, and
  works with or without autocommit. Both refuse a replica. The SQLite
  store sets `PRAGMA synchronous` to `EXTRA` and `PRAGMA fullfsync` on
  its connection and refuses a file that keeps no journal on disk.
- A failover to a server that was behind, or a restore, can still lose
  pairs, and the next process that starts records them again with the key
  it holds then. Before writers resume after either, compare the table
  with the one the old primary had, or stop sealing with the real keys in
  use.
- The store holds fingerprints, never keys: HMAC-SHA-256 with the real key
  as the HMAC key over a fixed label. Whoever reads the store learns which
  real key IDs share a key, and can test a guess of a key against its
  fingerprint. That does not help against a key of 32 random bytes; it
  does against a key that was made from a password or another guessable
  value. Give only the components that hold keys access to the table.
- The check finds a key that reaches Engines under two IDs. It does not
  find a key that is also used outside go-reseal, and it covers only the
  processes that are configured with the same store.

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
| `ErrUsageDenied` | `Consume` refused a slot. |
| `context.Canceled`, `context.DeadlineExceeded` | The context ended. |

Errors returned by your `KeyProvider` and `Consume` may contain secrets, so
they are never wrapped or quoted. Log them inside those implementations if you
need the cause.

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

| Policy | `Decrypt`, `NeedsRotation` | `Encrypt`, `Reencrypt` |
|---|---|---|
| `RefuseUnbound` (the zero value) | `ErrInvalidScope` | `ErrInvalidScope` |
| `DecryptUnbound` | allowed | `ErrInvalidScope` |
| `AllowUnbound` | allowed | allowed |

- `DecryptUnbound` serves while values that were stored without a binding
  are read under their old `Scope` and encrypted again under the `Scope` of
  their record.
- `AllowUnbound` serves for values that belong to no record, and for
  callers that put the record into the `ID` themselves.
- A refused call takes no usage slot and asks for no key.

### Permissions and retirement

`CanEncrypt` and `CanDecrypt` are permissions, and a permission that was
cleared can be set again:

| Change | Effect | Can it be undone? |
|---|---|---|
| Clear `CanEncrypt` | Nothing new is sealed with the generation. | Yes. The usage record of the real key keeps counting, so the limit holds across the pause. |
| Clear `CanDecrypt` | Values of the generation are not opened by Engines that have applied the change. | Yes: whoever may write the key ledger can set it again. It revokes nothing from a process that already holds the key or the plaintext. |
| Destroy the real key | No value of the generation is opened again by anyone. | No. With `contrib/awskms` that is deleting the wrapped key, or the KMS key under which it was wrapped. |

A generation that must never be read again is retired for good only by
destroying its real key. The row of the generation stays in the ledger
either way: a `Version` is never reused.

### When a real key is disclosed

One real key encrypts every value of its generation, and an old generation
stays readable in backups, replicas and logs after the stored values were
encrypted again. When a real key is disclosed: switch to a new generation,
encrypt every value again with `Reencrypt`, clear `CanDecrypt` of the old
generation, and treat every copy of the old stored values as disclosed.

### Keys in memory

A process holds its real keys in memory, and Go cannot erase them
reliably: the garbage collector and the cipher keep copies. Whoever reads
the memory of the process, a core dump or its swap space reads the keys.
Disable core dumps and swap for processes that hold real keys.

On processors without AES instructions (AES-NI, ARMv8 Crypto Extensions),
Go's AES does not run in constant time, and an attacker who measures the
timing on the same machine can learn about the key. Run on processors that
have them.

### What stops when a dependency fails

| What fails | What stops |
|---|---|
| The source of usage slots (`Consume`) | Encryption, once the slots a process holds are used up. Decryption continues. |
| The `KeyProvider` | Every operation that needs a key the provider does not return. |
| The metadata store of a `managed.Engine`, for longer than the lease | Encryption and decryption of the key sets whose lease ran out. |

The lease stops decryption too, so that a revocation takes effect in a
process that cannot reach the store. Choose the lease with both in mind:
how long a revoked key may still be used, and how long an outage of the
store the application must survive.

## What the operator guarantees

- The mapping (`KeyName`, `Version`) → `KeyID` is append-only: no key is
  replaced, no retired version is reused. `NewStatic` validates one ledger but
  cannot compare it with earlier deployments.
- The same key material always has the same `KeyID`, also under another
  `KeyName`, and every real key is 32 bytes from a cryptographic random
  source. An Engine refuses to seal with a key that it sealed with under
  another `KeyID`, and with another key than a `KeyID` sealed with
  before (`ErrKeyUnavailable`). It compares fingerprints that it keeps in
  memory, so the check alone covers one Engine for as long as it lives.
  With `EngineConfig.Identities` a `managed.Engine` extends it to every
  process that shares the store, and to earlier runs: see "Identities of
  real keys" below.
- `KeyProvider` returns the same key for the same ID and is safe for
  concurrent use, as is `Consume`. Nothing is encrypted under a key of 32
  zero bytes, which a provider returns when it reports no error for a key
  it did not find.
- The usage limit described above. Separate ledgers that use the same real
  key all declare the same limit for it, or all none, and keep it for the
  life of the key, across restarts too: an Engine compares only the rows it
  is given, and a ledger without the limit seals without taking
  slots.
- A process that holds usage slots is not copied while it runs. A restored
  snapshot of a virtual machine or a container, a clone or a checkpoint of
  the process has the same slots in memory a second time, and both copies
  spend them: the real key is then used beyond its record. Start copies
  from an image taken before the process started.
- Old ledgers, key IDs and recovery keys are kept together, and restoring
  from them is tested.

## Testing

```sh
go test -race ./...
go test -run '^$' -fuzz FuzzDecoder -fuzztime 30s .
npx @informalsystems/quint run spec/seal.qnt --main=sealMVP --invariant=safety
mise exec -- npx @informalsystems/quint verify spec/seal.qnt --main=sealMVP --invariant=safety --max-steps=20
```

Three further targets read their input as a list of steps and check after
every step what must hold in all states. `FuzzEngineStates` in `managed`
drives an Engine with two key sets that share their real keys through
Revisions, refreshes with stale, partial, failing, slow and contradicting
answers, time, restarts and used-up slots; it checks among others that a
value is sealed only with the current generation of the applied Revision,
within its lease and its deadline and with a slot. `FuzzBudgetStates`
drives a UsageBudget through failing requests, lost answers and restarts,
and checks that no more slots are handed out than the allocator recorded.
`FuzzProviderStates` in `contrib/awskms` drives a Provider through
requests, time, `Purge`, `Forget`, a failing KMS and withdrawn keys, and
checks that no key is answered or usable after its cache period.

`internal/mutate` checks the tests themselves: `mutations.json` lists
bugs that each break one promise of the library, such as a limit that is
not compared or a check that is skipped. `.github/workflows/mutation.yml`
seeds them one at a time, for the core and for each `contrib` module with
its database. A bug counts as found when a test fails on it. The run
fails when the tests pass with a bug in place, when the text of a bug is
no longer in the source, when the changed source does not compile, when
`go test` fails without a failing test, or when the tests a bug selects
do not pass on the unchanged source:

```sh
go run ./internal/mutate -module .
```

CI fuzzes every target for 30 seconds per run. `.github/workflows/fuzz.yml`
fuzzes them daily for 10 minutes each, keeps the corpus on the `fuzz-corpus`
branch, and opens an issue labelled `fuzz-failure` when a target fails.

`spec/budget.qnt` models `managed.UsageBudget` with its allocator: lost
answers, restarts and retirement. It checks that the slots used plus the
slots in memory never exceed what the allocator recorded.

`spec/lease.qnt` models `managed.Engine` with its store: Revisions, slow,
failed and outdated answers, and a writer that waits between its check and
its seal. It checks that nothing is sealed under a replaced or revoked state
or after the lease, that a contradicting state is never applied and stops
encryption, and that the applied Revision never goes back. Four variants
that drop one rule each must violate a property.

`spec/managed.qnt` joins the two for two processes that write one key set
with two real keys: each has its own Engine and its own slots, and both
draw on one allocator. It checks that the limit of a real key holds over
both processes, that a value is sealed with the real key whose slot was
taken, also when the key set switches to the other real key while a
writer waits, and the rules of the lease. The TLC model checker explores
every reachable state of a small size (`--backend=tlc`), and a simulation
covers a larger one. Four variants that drop one rule each must violate a
property. Further sizes make one of the real keys one
without a limit: they check that no slot of it is ever recorded, kept or
taken, and that a seal with it holds no slot, also when the writer took one
for the real key the key set had before.

Further sizes of the same model add what the environment may do, one
assumption at a time: two key sets that share the real keys and their
slots; real keys that the provider allows for a period and the
administrator withdraws; a wall clock that is set back; and a record of
the allocator that is set back, as by a restore. They check in addition
that nothing is sealed with a real key a period or more after it was
withdrawn, that a lease ends although the wall clock went back, and that a
process which found the record set back records nothing more for the real
key. The limit of a real key survives a record that is set back only for
one process that does not start again: the variants with a restart and
with a second process violate it, which states in the model what the
watermark of the allocators does not cover. The model does not contain
the encryption deadline, a store whose Revisions go back, or late answers
of the provider; `spec/keyperiod.qnt` covers the last.

The code is tested against the lease model, the budget model and the
joined model (model-based testing). Quint writes runs of a model as traces; a test makes the code take the same
steps, with everything around it under the test's control, and compares
what the code holds with the state of the model after every step.
`TestEngineFollowsTheLeaseModel` replays the lease model on a
`managed.Engine`, and `TestUsageBudgetFollowsTheBudgetModel` the budget
model on a `managed.UsageBudget`. `TestEnginesFollowTheJoinedModel`
replays the joined model, with one and with two key sets, on two processes
that are each an Engine with a UsageBudget: it holds a writer where the
model's writer can be interrupted, before its slot and between the slot
and the seal, and checks in addition that `Encrypt` refuses where the
model's process may not begin to write. The sizes of the joined model with
a key period, a wall clock that is set back and a record that is set back
are not replayed. `go test` replays the traces in
`managed/testdata/mbt`; CI writes new ones on every run. To write and
replay your own:

```sh
spec/mbt-traces.sh lease /tmp/traces 2000
spec/mbt-traces.sh budget /tmp/traces 2000
spec/mbt-traces.sh joined /tmp/traces 500
spec/mbt-traces.sh joined2 /tmp/traces 500
RESEAL_MBT_DIR=/tmp/traces go test -run 'Follows?The.*Model' ./managed/
```

Calls that run at the same time are checked for linearizability:
`internal/lincheck` records when each call started and returned and
searches for one order of the calls, each at some instant of its duration,
in which a sequential description gives every call its result.
`TestConsumeIsLinearizable` checks a `managed.UsageBudget` (exactly the
slots of the limit, and a refusal only when all are spent),
`TestEncryptAndRefreshAreLinearizable` a `managed.Engine` whose key set
is switched and revoked while callers encrypt and refresh, and
`TestAllocateIsLinearizable` the allocators of PostgreSQL, MySQL and
SQLite with several processes on one usage record.
The allocators are tested against a server that is killed without a
shutdown while slots are allocated, and started again
(`TestGrantsSurviveACrashOfTheServer` for PostgreSQL and MySQL, with the
commands in `RESEAL_TEST_POSTGRES_CRASH` and `RESEAL_TEST_POSTGRES_START`,
or `RESEAL_TEST_MYSQL_CRASH` and `RESEAL_TEST_MYSQL_START`), and against
writers that are killed in the middle of an allocation
(`TestGrantsSurviveAKilledWriter` for SQLite): no slot that was handed
out may be missing from the record afterwards.

`quint verify` runs the Apalache model checker and needs Java; `mise.toml`
pins Java and Node for it. The module `sealWithoutRecheck` omits the deadline
check after `Consume`. `spec/expect-violation.sh` checks that it violates
`noLateSeal` and fails when the checker stops for any other reason.

`spec/seal.qnt` is a [Quint](https://quint-lang.org) model of the steps
between the deadline checks, `Consume` and the seal, with several writers
sharing one real key. It checks that seals never exceed granted slots, that
slots never come back, and that nothing is sealed at or after the deadline.
The module `sealUnlimited` is the same path for a real key
without a limit: no `Consume`, no slot, and the same deadline checks.

`spec/keyperiod.qnt` models a real key that a key management service
allows for a period, as a `reseal.RevocableKeyProvider` gives it out:
requests, late answers, the wait for a usage slot and the withdrawal of the
key. It checks that nothing is sealed a period or more after the key was
withdrawn; a variant without the check before the seal must violate that.

`testdata/v1_vectors.json` holds ciphertexts produced independently of this
implementation (`testdata/gen_vectors.rb`). From the first release on they
are compatibility data: keep them, add new ones per release, and never
generate them again. They never come from this code. All
keys in this repository are test-only.

## License

[Apache-2.0](LICENSE).
