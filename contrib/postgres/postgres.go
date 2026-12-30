// Package postgres provides PostgreSQL-backed pieces for reseal's managed
// package. It is a separate module so that the reseal core stays free of
// database dependencies.
//
// The package uses database/sql only and works with any PostgreSQL driver.
// The optional notifier, which needs a connection of
// github.com/jackc/pgx/v5, is the separate module pgxnotifier; this module
// does not require pgx.
//
// # One set of tables for all processes
//
// Every connection of every process must resolve the names of the tables to
// the ones the key administrator maintains.
//
// With the option [InSchema] the statements of a KeyStore, a
// WrappedKeyStore or an IdentityStore name their tables in one schema. Such
// a name does not depend on the search_path, and no temporary table stands
// in for it: use the option wherever the schema is known when the program
// is written.
//
// Without it the statements name the tables without a schema: pin one
// trusted schema as the search_path in the connection settings (the DSN or
// the role's configuration), so that it also holds after a reconnect, and
// do not let the role create tables in a schema that comes earlier in the
// path. A temporary table comes before every schema of the search_path,
// whatever the setting: use pools that run no other statements, and revoke
// TEMPORARY on the database from their roles.
//
// Either way the KeyStore uses a table only when it is a permanent one: a
// temporary table that the name resolves to, or an unlogged table, which a
// crash empties, is answered like a table without rows. The WrappedKeyStore
// and the IdentityStore fail with [ErrNotPermanent] for such a table.
//
// # Notifications
//
// The trigger of [NotifySchema] announces every committed change of the key
// sets on the channel [NotifyChannel], without a payload. A
// managed.KeyNotifier that listens there makes a managed.Engine read the
// key sets soon after a change instead of at its next poll. The module
// pgxnotifier provides one for pgx/v5; with another driver, implement
// managed.KeyNotifier on that driver's listener. Notifications only bring
// the next read forward; an Engine without them polls as usual.
//
// # Key set store
//
// [KeyStore] implements managed.KeyMetadataStore on the tables defined by
// [KeySetSchema]: the key administrator records there which generations a
// key set has, which one is the current one and what each may be used for,
// and a managed.Engine reads it at start and with every refresh.
//
// The KeyStore only reads. Give its role SELECT on the two tables and
// nothing else. Connect it to the primary: an answer from a standby can be
// behind and is refused with [ErrNotPrimary]. Only a server in recovery is
// recognized that way: a logical replica, and a server that was promoted
// while the primary still runs, answer like a primary, so keep both out of
// the KeyStore's connection settings. A connection pooler or proxy
// that answers from a cache must not sit in between. The note on the
// search_path above applies to these tables as well.
//
// The triggers of [KeySetSchema] increase a key set's revision with every
// change and refuse to change the real key of a generation, to delete a
// generation or a key set, and to lower a revision. A restore of the
// database to an older state lowers revisions all the same; after one, give
// every key set a revision above the highest one the writers have seen
// before they refresh again.
//
// The triggers guard against mistakes, not against a role that may disable
// or drop them: give write access to the tables only to the administrator.
//
// # Errors
//
// Errors other than the classes below wrap the driver's error, which can
// contain connection or SQL details. They are meant for the operator's logs
// of the trusted component. managed.Engine does not pass them on; a
// caller that uses a store directly must treat them as sensitive.
//
// # Wrapped keys
//
// [WrappedKeyStore] keeps the wrapped form of real keys in the table of
// [WrappedKeySchema]: what a key management service returned when it
// encrypted a real key, as contrib/awskms uses it. It is optional, and one
// place to keep wrapped keys among others: its Load has the signature such
// a provider of real keys reads wrapped keys with. The table only grows:
// a wrapped key is the only copy of its real key, so no statement changes
// or deletes one.
package postgres

import "errors"

// Error classes of this package, for use with [errors.Is].
var (
	// ErrInvalidArgument reports a nil database, or a name or an ID the
	// tables cannot hold.
	ErrInvalidArgument = errors.New("reseal/postgres: invalid argument")
	// ErrNotDurable reports that the server does not write commits through
	// to disk (fsync is off), or that the transaction could not be made to
	// wait for its commit: a commit that a crash can lose confirms nothing.
	ErrNotDurable = errors.New("reseal/postgres: commits are not durable")
)

// prepare makes the commit of the transaction wait until it is on disk,
// and on the synchronous standbys when the server has any, whatever
// synchronous_commit the role, the database or the session sets: a stronger
// setting is kept, a weaker one is replaced by on for this transaction. It
// also reads whether the server writes through to disk at all and whether
// it is in recovery.
const prepare = `
SELECT pg_catalog.set_config('synchronous_commit',
           CASE WHEN pg_catalog.current_setting('synchronous_commit') IN ('on', 'remote_apply')
                THEN pg_catalog.current_setting('synchronous_commit') ELSE 'on' END,
           true),
       pg_catalog.current_setting('fsync'),
       pg_catalog.pg_is_in_recovery()`
