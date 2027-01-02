// Package postgres provides PostgreSQL-backed pieces for reseal's managed
// package. It is a separate module so that the reseal core stays free of
// database dependencies.
//
// The package uses database/sql only and works with any PostgreSQL driver.
//
// # One set of tables for all processes
//
// Every process must use the tables the key administrator maintains. Both
// stores therefore require the option [InSchema], and their statements name
// the tables in that schema. Such a name does not depend on the
// search_path: no table or view of another schema, and no temporary table,
// stands in for it. Let only the administrator own that schema and create
// objects in it.
//
// The KeyStore uses a table only when it is a permanent one: an unlogged
// table, which a crash empties, is answered like a table without rows. The
// WrappedKeyStore fails with [ErrNotPermanent] for such a table.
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
// that answers from a cache must not sit in between.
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

// ErrInvalidArgument reports a nil database, a missing or invalid schema, a
// name, an ID or a wrapped key the tables cannot hold, or a replacement that
// is the wrapped key it replaces.
var ErrInvalidArgument = errors.New("reseal/postgres: invalid argument")
