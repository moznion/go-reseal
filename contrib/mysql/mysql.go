// Package mysql provides MySQL-backed pieces for reseal's managed package.
// It is a separate module so that the reseal core stays free of database
// dependencies; it uses database/sql only and works with any MySQL driver.
//
// # Strict SQL mode
//
// Write the tables of this package only from sessions with a strict
// sql_mode (STRICT_TRANS_TABLES, the server's default). Without it MySQL
// does not refuse a value that does not fit its column: it cuts a key ID
// that is too long and stores a deadline it cannot read as the zero date.
//
// # One set of tables for all processes
//
// Every connection of every process must resolve the names of the tables to
// the ones the key administrator maintains.
//
// With the option [InDatabase] the statements of a KeyStore, a
// WrappedKeyStore or an IdentityStore name their tables in one database:
// use the option wherever the database is known when the program is
// written. Without it the statements name the tables without a database,
// and every connection must use the same default database: name it in the
// connection settings (the DSN), so that it also holds after a reconnect.
//
// A temporary table of a session is found before the permanent table of
// the same name, with or without a database in the name. Each call
// therefore asks the server what the name resolves to on its connection,
// and fails with [ErrUnusableTable] unless that is a permanent InnoDB
// table.
//
// # Key set store
//
// [KeyStore] implements managed.KeyMetadataStore on the tables defined by
// [KeySetSchema]: the key administrator records there which generations a
// key set has, which one is the current one and what each may be used for,
// and a managed.Engine reads it at start and with every refresh.
//
// The KeyStore only reads. Give its account SELECT on the two tables and
// nothing else, and a pool that is used for nothing else. It reads with one
// statement in a read-only READ COMMITTED transaction of its own, so that
// the read neither reuses the snapshot of a transaction somebody left open
// on the connection nor runs at an isolation level somebody set for the
// next transaction; a connection that has a transaction open fails the
// Load. A connection without autocommit is refused with [ErrNoAutocommit],
// and one whose isolation level is READ UNCOMMITTED, which would read a
// switch the administrator has not committed, with [ErrReadUncommitted]:
// such settings show that the pool is not the KeyStore's own. Connect it to
// the source server: an answer from a replica can be behind. It refuses a
// server that reports read_only, super_read_only or innodb_read_only with
// [ErrNotPrimary]; run every replica with read_only on, because a writable
// replica cannot be told from the source. A proxy that answers from a cache
// must not sit in between. The note on the default database above applies
// to these tables as well. Key set names and key IDs are limited to 255
// bytes.
//
// The triggers of [KeySetSchema] increase a key set's revision with every
// change and refuse to change the real key of a generation, to delete a
// generation or a key set, and to lower a revision. TRUNCATE fires no
// trigger: give the administrator's account no DROP privilege on either
// table. The foreign key protects the key sets' table from TRUNCATE only
// while foreign_key_checks is on. A restore of the database to an older state lowers
// revisions all the same; after one, give every key set a revision above
// the highest one the writers have seen before they refresh again.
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
package mysql

import "errors"

// Error classes of this package, for use with [errors.Is].
var (
	// ErrInvalidArgument reports a nil database, or a name or an ID the
	// tables cannot hold.
	ErrInvalidArgument = errors.New("reseal/mysql: invalid argument")
	// ErrNotDurable reports that the server does not write every commit
	// through to disk: innodb_flush_log_at_trx_commit is not 1, or the
	// binary log is on and sync_binlog is not 1. A commit that a crash can
	// lose confirms nothing.
	ErrNotDurable = errors.New("reseal/mysql: commits are not durable")
)

// maxKeyID is the length of the columns for names and key IDs in bytes.
const maxKeyID = 255
