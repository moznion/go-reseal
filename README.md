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

## Minimal configuration

```go
engine, err := reseal.NewStatic(reseal.StaticConfig{
	Metadata: []reseal.KeyMetadata{{
		KeyName: "pii", KeyID: "pii-key-001", Version: 1,
		CanEncrypt: true, CanDecrypt: true,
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

A key set without a `CanEncrypt` row is read-only: `Decrypt` works, `Encrypt`
and `Reencrypt` fail with `ErrKeyUnavailable`.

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

Receive the result in a separate variable. On any error — a failed
authentication, a reached deadline, a cancelled context — the result is nil,
and assigning it to the variable that holds the stored value would lose that
value. The input slice itself is never modified.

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

The deadline is checked before the key is resolved and once more immediately
before sealing. The guarantee is that the deadline had not
been reached at that last check. The seal itself, returning the value and your
write to the store happen after it and are not bounded by the deadline.

## Number of values under one key

The nonces of XAES-256-GCM have 192 random bits, so the number of values
under one real key needs no limit, and the library does not count them.

## Key sets from a metadata store

`managed.Engine` offers the four operations of `reseal.Engine` on key sets
whose state it reads from a `managed.KeyMetadataStore`, so that a switch of
the current generation needs no restart:

```go
engine, err := managed.NewEngine(ctx, managed.EngineConfig{
	Store:         store, // where the administrator maintains the key sets
	Keys:          keys,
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
  sealed under the previous state, also by calls that were waiting for a
  key. A lower `Revision` is never applied.
- Each state has a lease of `LeaseDuration`, counted from the start of the
  `Refresh` that confirmed it. When no `Refresh` succeeds in that time,
  encryption and decryption fail with `managed.ErrLeaseExpired`. A failed,
  late or outdated answer extends nothing.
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
  waiting for a key fails the same way when its wait ends.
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
- Name the schema of the tables with the option `postgres.InSchema`
  (`postgres.NewKeyStore(db, postgres.InSchema("reseal"))`, likewise for
  the other stores of the module): the statements then do not depend on the
  `search_path`, and no temporary table stands in for a table. Without the
  option, pin one schema as the `search_path` in the connection settings so
  that it also holds after a reconnect.
- The store returns no key set when a table name resolves to a temporary
  or an unlogged table. Revoke `TEMPORARY` on the database from its role.
- Give the store's role `SELECT` on the two tables and nothing else, and
  write access to the administrator's role only.
- After a restore of the database to an older state, give every key set a
  revision above the highest one the writers have seen. A process that
  starts after the restore has seen nothing: pass the lowest revision it
  may accept as `EngineConfig.MinRevisions`, from a place the restore does
  not set back, and `NewEngine` refuses an older state.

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
- Name the database of the tables with the option `mysql.InDatabase`, or
  name the default database in the DSN so that it also holds after a
  reconnect. A temporary table of a session is found before the permanent
  table either way: each call asks the server what the name resolves to and
  fails with `ErrUnusableTable` unless that is a permanent InnoDB table.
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

Run the statements of `sqlite.KeySetSchema` in order, once, in a file that
is not a database of the application. The rules are those of the PostgreSQL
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
- Open the file with SQLite's file locking, not with `nolock=1`. When
  several hosts use the same key set, keep it in a shared database instead.

## Real keys wrapped by AWS KMS

The separate module `github.com/moznion/go-reseal/contrib/awskms` provides a
`KeyProvider` whose real keys are wrapped by AWS KMS. Only the wrapped key
is stored; a process obtains the real key from KMS and holds it in memory
for a limited time. The stored format does not change.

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
  `UseWithin` (10 seconds by default) of its request.
- A wrapped key is bound to its real key ID and to the KMS key: KMS refuses
  one that is presented for another real key ID. The binding is the
  encryption context `reseal:key_id`, which appears in CloudTrail; pairs of
  your own can be added with `Context`.
- Disabling the KMS key or removing `kms:Decrypt` stops every process
  within the cache period. A process does not use a key beyond it. The
  period counts from before the request to KMS, and an answer that arrives
  after it is not used. The Engine asks the Provider immediately before the
  seal whether the period has ended, and starts over with a new request to
  KMS when it has. For a Provider without a cache the period is
  `UseWithin`.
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
	MaxEncryptions:    1_000_000_000,      // optional: how many the administrator plans
	PrepareWithin:     7 * 24 * time.Hour, // what the switch takes
	TargetGenerations: 3,
}
decision, err := policy.Evaluate(managed.RotationState{
	ActivatedAt: activatedAt, // first enabled for writing; never moves
	Allocated:   encryptions, // as the administrator counts them
	PeakRate:    1000,        // encryptions per second, at peak
	Generations: 4,
	Now:         time.Now(),
})
```

- `RotationStop`: the deadline has come (`RotationAgeReached`) or the
  planned number of encryptions is reached or exceeded
  (`RotationUsageReached`); switch at once. From the deadline on every
  Engine refuses to encrypt. The library does not count encryptions, so
  writers go on after the planned number until the switch reaches them.
- `RotationPrepare`: the deadline, or the planned number at `PeakRate`, is
  within `PrepareWithin`. At 1000 per second a key of 10^9 lasts about
  11.6 days, far less than 90 days.
- `MigrationDue` reports more generations than the target. It asks for
  re-encryption of old values and never holds back a new generation.
- `policy.Generation` returns the ledger row of a new generation with the
  policy's deadline.
- A policy may leave `MaxEncryptions` 0. Then only the deadline is judged:
  `Allocated` and `PeakRate` are not read, and no decision names the usage
  as a reason.
- A state that cannot be true, such as a real key enabled in the
  future, is an error: treat the key as not usable until the records are
  corrected.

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

A real key ID has one key, and a key has one real key ID. An Engine notices
a `KeyProvider` that breaks this for the keys it sealed with itself. A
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
  answer within `LoadTimeout` all end the call with `ErrKeyUnavailable`.
  Decrypting does not ask the store.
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
- A refused call asks for no key.

### Permissions and retirement

`CanEncrypt` and `CanDecrypt` are permissions, and a permission that was
cleared can be set again:

| Change | Effect | Can it be undone? |
|---|---|---|
| Clear `CanEncrypt` | Nothing new is sealed with the generation. | Yes. |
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
  concurrent use. Nothing is encrypted under a key of 32
  zero bytes, which a provider returns when it reports no error for a key
  it did not find.
- Old ledgers, key IDs and recovery keys are kept together, and restoring
  from them is tested.

## Testing

```sh
go test -race ./...
go test -run '^$' -fuzz FuzzDecoder -fuzztime 30s .
npx @informalsystems/quint run spec/seal.qnt --main=sealMVP --invariant=safety
mise exec -- npx @informalsystems/quint verify spec/seal.qnt --main=sealMVP --invariant=safety --max-steps=20
```

Two further targets read their input as a list of steps and check after
every step what must hold in all states. `FuzzEngineStates` in `managed`
drives an Engine with two key sets that share their real keys through
Revisions, refreshes with stale, partial, failing, slow and contradicting
answers, time, restarts and a provider that fails; it checks among others that a
value is sealed only with the current generation of the applied Revision,
within its lease and its deadline.
`FuzzProviderStates` in `contrib/awskms` drives a Provider through
requests, time, `Purge`, `Forget`, a failing KMS and withdrawn keys, and
checks that no key is answered or usable after its cache period.

`internal/mutate` checks the tests themselves: `mutations.json` lists bugs
that each break one promise of the library, such as a value that is not
authenticated or a check that is skipped. `.github/workflows/mutation.yml`
seeds them one at a time, for the core and for each `contrib` module with
its database. A bug counts as found when a test fails on it. The run fails
when the tests pass with a bug in place, when the text of a bug is no longer
in the source, when the changed source does not compile, when `go test`
fails without a failing test, or when the tests a bug selects do not pass on
the unchanged source:

```sh
go run ./internal/mutate -module .
```

CI fuzzes every target for 30 seconds per run. `.github/workflows/fuzz.yml`
fuzzes them daily for 10 minutes each, keeps the corpus on the `fuzz-corpus`
branch, and opens an issue labelled `fuzz-failure` when a target fails.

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
assumption at a time: two key sets that share the real keys; real keys that
the provider allows for a period and the administrator withdraws; and a
wall clock that is set back. They check in addition that nothing is sealed
with a real key a period or more after it was withdrawn, and that a lease
ends although the wall clock went back. The model does not contain the
encryption deadline, a store whose Revisions go back, or late answers of
the provider; `spec/keyperiod.qnt` covers the last.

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
model with a key period and a wall clock that is set back are not replayed.
`go test` replays the traces in `managed/testdata/mbt`; CI writes new ones
on every run. To write and replay your own:

```sh
spec/mbt-traces.sh lease /tmp/traces 2000
spec/mbt-traces.sh joined /tmp/traces 500
spec/mbt-traces.sh joined2 /tmp/traces 500
RESEAL_MBT_DIR=/tmp/traces go test -run 'Follows?The.*Model' ./managed/
```

Calls that run at the same time are checked for linearizability:
`internal/lincheck` records when each call started and returned and
searches for one order of the calls, each at some instant of its duration,
in which a sequential description gives every call its result.
`TestEncryptAndRefreshAreLinearizable` checks a `managed.Engine` whose key
set is switched and revoked while callers encrypt and refresh.

`quint verify` runs the Apalache model checker and needs Java; `mise.toml`
pins Java and Node for it. The module `sealWithoutRecheck` omits the deadline
check before the seal. `spec/expect-violation.sh` checks that it violates
`noLateSeal` and fails when the checker stops for any other reason.

`spec/seal.qnt` is a [Quint](https://quint-lang.org) model of the steps
between the first check of the deadline, the wait for the key, the last
check and the seal, with several writers. It checks that nothing is sealed
at or after the deadline.

`spec/keyperiod.qnt` models a real key that a key management service
allows for a period, as a `reseal.RevocableKeyProvider` gives it out:
requests, late answers, a writer that is held up and the withdrawal of the
key. It checks that nothing is sealed a period or more after the key was
withdrawn; a variant without the check before the seal must violate that.

`testdata/v1_vectors.json` holds ciphertexts produced independently of this
implementation (`testdata/gen_vectors.rb`). From the first release on they
are compatibility data: keep them, add new ones per release, and never
generate them again. They never come from this code. All
keys in this repository are test-only.

## License

[Apache-2.0](LICENSE).
