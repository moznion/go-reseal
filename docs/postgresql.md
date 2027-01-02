# Stores on PostgreSQL

This document describes the module
`github.com/moznion/go-reseal/contrib/postgres`: a store for the state of
key sets and a store for wrapped real keys. It is a separate module so that
the core depends on no database. It uses `database/sql` only and works with
any PostgreSQL driver.

| Store | Holds | Tables | Used by |
|---|---|---|---|
| `KeyStore` | which generations a key set has, and what each may be used for | `postgres.KeySetSchema` | `managed.Engine`, see [managed.md](managed.md) |
| `WrappedKeyStore` | real keys, encrypted by a key management service | `postgres.WrappedKeySchema` | a `KeyProvider`, see [aws-kms.md](aws-kms.md) |

Both are independent: use either one alone. Neither holds a real key in
plaintext.

Both stores require the option `postgres.InSchema`, which names the schema of
their tables, and refuse to be created without it. Their statements then do
not depend on the `search_path`: no temporary table, and no table or view of
another schema, stands in for a table. Let only the administrator own that
schema and create objects in it.

The statements of the stores and the triggers use the functions and
operators of `pg_catalog` only, whatever the `search_path` is. A function, an
operator or a view that another role created in another schema therefore does
not run with the privileges of the store, nor in a trigger with those of the
administrator. For the triggers this depends on the database, not on the
version of the Go module: each trigger function must have the setting
`search_path = pg_catalog, pg_temp`, as the DDL of this version creates it.

To create the tables, run the DDL with their schema as the only one of the
`search_path`: it names no schema itself.

Other SQL of the administrator is not protected that way. Run it with
`SET search_path = pg_catalog, pg_temp` and put the schema before the name of
each table, as the examples below do. Otherwise a table, a view, a function or
an operator that another role created in a schema of the `search_path` can be
used, and its code runs with the privileges of the administrator.

## Key sets

```go
store, err := postgres.NewKeyStore(db, postgres.InSchema("reseal")) // connected to the primary
```

Create the tables from `postgres.KeySetSchema` once. The administrator
keeps one row per key set in `encryption_key_sets` and one row per
generation in `encryption_key_versions`; the store only reads them, with
one statement per `Load`.

- Triggers increase the revision of a key set with every change of its rows
  and refuse to lower it, to change the real key of a generation and to
  delete a generation or a key set. To retire a generation, set its `status`
  to `disabled`.
- A `status` applies to its own key set only. A real key that several key
  sets name stays usable in each of them until its generation there is
  disabled too. Before and after a revocation, list every generation that
  names the real key:

  ```sql
  SELECT key_name, version, status
  FROM reseal.encryption_key_versions -- the schema of the tables
  WHERE key_id = 'pii-key-001'
  ORDER BY key_name, version;
  ```

  The query covers the tables of one schema. Repeat it for every other
  schema and database that holds such tables, and check static ledgers as
  well.
- An `INSERT` of a generation has to name its `status`; there is no default.
  Add a new generation as `decrypt_only`. A `current` generation needs its
  encryption deadline in `expires_at`.
- `lease_seconds` of a key set shortens the lease of its state below
  `EngineConfig.LeaseDuration`; `NULL` leaves it as it is.
- To switch the current generation, set the `status` of the old row to
  `decrypt_only` and then that of the new one to `current`, in one
  transaction. To change a key set only if
  nobody else changed it, begin that transaction with
  `UPDATE reseal.encryption_key_sets SET revision = revision + 1 WHERE key_name = $1 AND revision = $2`
  and go on only when it updated a row.
- An answer from a database in recovery, such as a standby, is refused. A
  logical replica, and a server that was promoted while the primary still
  runs, answer like a primary: keep both out of the store's connection
  settings.
- The store returns no key set when a table is an unlogged one.
- Give the store's role `SELECT` on the two tables and nothing else, and
  write access to the administrator's role only.
- After a restore of the database to an older state, give every key set a
  revision above the highest one the writers have seen. `Engine.Status`
  reports the applied revision only; when it reports a `Conflict`, the
  writer may have seen a higher one. A process that
  starts after the restore has seen nothing: pass the lowest revision it
  may accept as `EngineConfig.MinRevisions`, from a place the restore does
  not set back, and `NewEngine` refuses an older state.

## Wrapped real keys

When a key management service wraps the real keys, as with
`contrib/awskms`, the wrapped keys must be stored somewhere. Where is the
user's choice. `contrib/postgres` provides one ready place, a
`WrappedKeyStore` on the table of `WrappedKeySchema`:

```go
store, err := postgres.NewWrappedKeyStore(db, postgres.InSchema("reseal"))

err = store.Add(ctx, "pii-key-001", wrapped)             // the administrator, once per real key
err = store.Replace(ctx, "pii-key-001", wrapped, again)  // after wrapping the same key again
wrapped, err = store.Load(ctx, "pii-key-001")            // every process: the newest one
```

- `Load` has the `func(context.Context, string) ([]byte, error)` signature
  that `awskms.Config.Wrapped` expects, so you can pass `store.Load`
  directly. Any other function with that signature replaces it: the store is
  not required.
- A wrapped key is the only copy of its real key, so the table only
  grows. `Add` stores the first wrapped key of a real key ID, and
  `Replace` adds the same key wrapped again as the newest one, given the
  wrapped key that is the newest now. Every earlier wrapped key stays, and
  the table refuses every UPDATE and DELETE. To destroy a real key, its
  earlier wrapped keys count too: see
  [Destroying a real key](operations.md#destroying-a-real-key).
- Give the role of the processes `SELECT` on the table and nothing else, and
  the administrator's role `SELECT` and `INSERT`: `Add`, `Replace` and the
  trigger read the table as well.
- The store fails with `postgres.ErrNotPermanent` when the table is an
  unlogged one.
- A wrapped key has at most 65536 bytes. `Add`, `Replace` and the table refuse
  a larger one. `Load` checks the size in the database and fails with
  `postgres.ErrWrappedKeyTooLarge` instead of fetching it, also from a table
  that lacks the limit, so a row cannot exhaust the memory of the processes.
  To recover, insert the earlier wrapped key again as the next `wrapping`.
- The store does not interpret the bytes and needs no key management
  service. A wrapped key is useless without the service that unwraps it,
  so it may live in the same database as the data and be read from a
  replica (though a lagging replica may not have a newly added key yet).
- `Add` and `Replace` run in a transaction of their own and report success
  only after its commit, and `Load` returns committed wrapped keys only. A
  provider that cached a real key whose wrapped key was then rolled back
  would write values that nothing can read later. A store of your own has
  to keep both rules.
- Back the table up before the first value is encrypted with a new real
  key, and keep the backups as long as the data. A database that is
  restored to a state from before an `Add` no longer has that wrapped key,
  and the values of its real key cannot be read again.
- When a replacement does not unwrap, the earlier wrapped key is still in
  the table: insert it again as the next `wrapping` of its real key.
