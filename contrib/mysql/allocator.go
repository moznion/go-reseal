// Package mysql provides MySQL-backed pieces for reseal's managed package.
// It is a separate module so that the reseal core stays free of database
// dependencies; it uses database/sql only and works with any MySQL driver.
//
// # Usage allocator
//
// [Allocator] implements managed.UsageAllocator on the table defined by
// [Schema]. The table is the durable record of how many usage slots of each
// real key were handed out. Every writer of a real key must use the same
// table, and the database must not lose committed allocations or be rolled
// back to an older state; after a fail-over or a restore that cannot
// guarantee this, stop encrypting with the affected keys and switch to new
// ones.
//
// The table must be an InnoDB table on a server that enforces CHECK
// constraints (MySQL 8.0.16 or later). Connect the Allocator to the source
// server, never to a replica: it refuses a server that reports read_only,
// super_read_only or innodb_read_only with [ErrNotPrimary], and a writable
// replica cannot be told from the source. A commit must be on disk before
// the server acknowledges it: otherwise a crash loses allocations whose
// slots were already handed out. The Allocator refuses a server whose
// innodb_flush_log_at_trx_commit is not 1, or whose binary log is on while
// sync_binlog is not 1, with [ErrNotDurable]. It cannot see how the
// replicas follow: with asynchronous replication, a fail-over to a replica
// that is behind loses allocations all the same.
//
// The Allocator remembers the highest record it saw committed for each
// real key. When the record shows less, after a restore or a fail-over
// that lost commits, it grants nothing more for the key and reports
// [ErrRecordWentBack]. This finds only what the running process saw: a
// process that starts after the record went back, and slots another
// process handed out, are not covered.
//
// A COMMIT that was sent does not end with the request's context: the
// driver waits for the server's answer. Set a read timeout in the
// connection settings (readTimeout in the DSN of go-sql-driver/mysql), so
// that a server that stops answering does not hold the request, and
// managed.UsageBudget's Close with it, for as long as the connection
// lives.
//
// # Strict SQL mode
//
// Write the tables of this package only from sessions with a strict
// sql_mode (STRICT_TRANS_TABLES, the server's default). Without it MySQL
// does not refuse a value that does not fit its column: it cuts a key ID
// that is too long and stores a deadline it cannot read as the zero date.
//
// # One table for all writers
//
// Every connection of every writer must resolve encryption_key_usage to
// the same table. Writers that use different tables draw on separate
// records, and the same real key is then used beyond its limit.
//
// With the option [InDatabase] the statements of an Allocator, a KeyStore
// or a WrappedKeyStore name their tables in one database: use the option
// wherever the database is known when the program is written. Without it
// the statements name the tables without a database, and every connection
// must use the same default database: name it in the connection settings
// (the DSN), so that it also holds after a reconnect.
//
// A temporary table of a session is found before the permanent table of
// the same name, with or without a database in the name. Each call
// therefore asks the server what the name resolves to on its connection,
// and fails with [ErrUnusableTable] unless that is a permanent InnoDB
// table.
//
// # Trust boundary
//
// The Allocator runs UPDATE on the table directly. The triggers of [Schema]
// refuse the statements that would hand out slots a second time by mistake:
// lowering allocated, changing the key ID or the limit of a row and
// deleting a row, also with REPLACE. TRUNCATE fires no trigger: give no
// account the DROP privilege on the table. The triggers do not stop an
// account that may drop them, or that raises allocated to block a key.
// [Allocator.CheckAccount] reports an account that holds the privileges to
// do so; call it when the component starts. Run the Allocator only in a component
// that is trusted with the usage record — the process that holds the keys, or
// an allocation service — and give no other account write access to the
// table. A pool of its own does not separate privileges; it only keeps a
// business workload that exhausts its pool from blocking refills, which is
// why a small dedicated pool is still recommended.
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
// the highest one the writers have seen before they refresh again. If the
// restore also set back the usage record, raising revisions does not
// recover the slots already handed out: as described for the Allocator,
// stop encrypting with the affected real keys and switch to new ones before
// writing resumes.
//
// # Errors
//
// Errors other than the classes below wrap the driver's error, which can
// contain connection or SQL details. They are meant for the operator's logs
// of the trusted component. managed.UsageBudget and managed.Engine do not
// pass them on; a caller that uses the Allocator or the KeyStore directly
// must treat them as sensitive.
//
// The Allocator does not repeat a failed transaction. A lock wait that timed
// out, a connection that broke and a commit whose outcome is unknown are all
// reported as errors; managed.UsageBudget asks again with a new request
// after its back-off.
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

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"math"
)

//go:embed schema.sql
var schema string

// Schema is the DDL of the table the Allocator uses, with the triggers that
// keep its record from going back: one statement per element, to be run in
// order, once, when the database is set up. The Allocator never creates or
// alters the table.
var Schema = statements(schema)

// Error classes of this package, for use with [errors.Is].
var (
	// ErrInvalidArgument reports a nil database, a key ID that is empty or
	// longer than 255 bytes, a declared limit outside 1 to 2^32 or a size
	// outside 1 to 2^63-1.
	ErrInvalidArgument = errors.New("reseal/mysql: invalid argument")
	// ErrNotGranted reports that the database granted nothing: the key has
	// no row, is disabled, has reached its limit, or is recorded with a
	// limit other than the declared one.
	ErrNotGranted = errors.New("reseal/mysql: no usage slot granted")
	// ErrNotDurable reports that the server does not write every commit
	// through to disk: innodb_flush_log_at_trx_commit is not 1, or the
	// binary log is on and sync_binlog is not 1. Slots of a commit that a
	// crash can lose must not be handed out.
	ErrNotDurable = errors.New("reseal/mysql: commits are not durable")
	// ErrRecordWentBack reports that the usage record of the key shows
	// fewer allocated slots than this process saw committed: the database
	// was restored to an older state or lost commits. Slots that were
	// handed out would be handed out again, so the Allocator grants nothing
	// for the key until the process ends. Stop encrypting with the key and
	// switch to a new one.
	ErrRecordWentBack = errors.New("reseal/mysql: the usage record went back")
)

const (
	// maxLimit is the highest limit a real key can have: 2^32 encryptions.
	maxLimit = 1 << 32
	// maxKeyID is the length of the key_id column in bytes.
	maxKeyID = 255
)

// lockRow locks the row of the key by its primary key and reads the record.
// The grant is computed from what this statement read, and holds because
// the lock is kept until the commit. The last columns tell whether the
// server that answers is read-only, as a replica is, and whether it writes
// every commit through to disk: the redo log at each commit, and the binary
// log, which a crash recovery and the replicas follow, when it is on.
const lockRow = `
SELECT allocated, max_encryptions, enabled,
       (@@global.read_only OR @@global.super_read_only OR @@global.innodb_read_only),
       (@@global.innodb_flush_log_at_trx_commit = 1 AND (NOT @@global.log_bin OR @@global.sync_binlog = 1))
FROM encryption_key_usage
WHERE key_id = ?
FOR UPDATE`

// record adds the grant. Its conditions repeat what was read under the
// lock, so that a statement that would break the record changes no row.
const record = `
UPDATE encryption_key_usage
SET allocated = allocated + ?
WHERE key_id = ? AND enabled = 1
  AND max_encryptions = ?
  AND max_encryptions - allocated >= ?`

// Allocator records usage slots in MySQL. It is safe for concurrent use.
type Allocator struct {
	db              *sql.DB
	opts            options
	lockRow, record string
	mark            watermark
}

// NewAllocator returns an Allocator that uses db. Name the database that
// holds the one table all writers share with [InDatabase]; without the
// option every connection of db must use it as its default database. See
// the package documentation.
func NewAllocator(db *sql.DB, opts ...Option) (*Allocator, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: db is nil", ErrInvalidArgument)
	}
	o, err := apply(opts)
	if err != nil {
		return nil, err
	}
	return &Allocator{db: db, opts: o, lockRow: o.in(lockRow), record: o.in(record)}, nil
}

// Allocate records up to size more slots for keyID and returns the number
// recorded, which is at least 1 and at most size. It grants only when
// maxEncryptions, the limit the caller's ledger declares, equals the limit
// recorded for the key.
//
// It runs one short Read Committed transaction of its own on one connection
// and returns a number only after the commit succeeded. On any error —
// including a commit whose outcome is unknown — the caller must not use
// slots from this call; the database may have recorded them, and they are
// then lost.
//
// It returns ErrNotGranted when the key is unknown, disabled or exhausted, or
// when the limits differ, [ErrNotPrimary] when the server is read-only,
// [ErrNotDurable] when the server does not write every commit through to
// disk, [ErrUnusableTable] when the name of the table resolves to a
// temporary table, a view or a table that is not InnoDB, and
// [ErrRecordWentBack] when the record of the key shows fewer slots than
// this Allocator saw committed, from then on for every call.
// Other errors wrap the driver's error and can contain connection or SQL
// details.
func (a *Allocator) Allocate(ctx context.Context, keyID string, maxEncryptions, size uint64) (uint64, error) {
	if keyID == "" || len(keyID) > maxKeyID {
		return 0, fmt.Errorf("%w: key ID must be 1 to %d bytes", ErrInvalidArgument, maxKeyID)
	}
	if maxEncryptions < 1 || maxEncryptions > maxLimit {
		return 0, fmt.Errorf("%w: declared limit must be 1 to 2^32", ErrInvalidArgument)
	}
	if size < 1 || size > math.MaxInt64 {
		return 0, fmt.Errorf("%w: size must be 1 to 2^63-1", ErrInvalidArgument)
	}
	// Bytes, not text: the driver must not convert the ID to a character
	// set on its way to the binary column.
	id := []byte(keyID)

	if a.mark.wentBack(keyID) {
		return 0, ErrRecordWentBack
	}
	tx, err := a.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, fmt.Errorf("reseal/mysql: begin: %w", err)
	}
	// After a successful Commit this is a no-op.
	defer func() { _ = tx.Rollback() }()

	// A temporary table of this session would be found before the record.
	if err := a.opts.usable(ctx, tx, "encryption_key_usage"); err != nil {
		return 0, err
	}
	var allocated, limit, enabled, readOnly, durable int64
	switch err := tx.QueryRowContext(ctx, a.lockRow, id).Scan(&allocated, &limit, &enabled, &readOnly, &durable); {
	case errors.Is(err, sql.ErrNoRows):
		return 0, fmt.Errorf("%w: key is unknown", ErrNotGranted)
	case err != nil:
		return 0, fmt.Errorf("reseal/mysql: lock: %w", err)
	}
	// A replica's record can be behind the source's, and what is written
	// to it does not reach the other writers.
	if readOnly != 0 {
		return 0, ErrNotPrimary
	}
	if durable != 1 {
		return 0, fmt.Errorf("%w: innodb_flush_log_at_trx_commit and sync_binlog must be 1", ErrNotDurable)
	}
	if a.mark.check(keyID, allocated) {
		return 0, ErrRecordWentBack
	}
	if limit < 1 || limit > maxLimit || allocated < 0 || allocated > limit || (enabled != 0 && enabled != 1) {
		return 0, errors.New("reseal/mysql: the usage record of the key is out of range")
	}
	if enabled != 1 || uint64(limit) != maxEncryptions || allocated == limit {
		return 0, fmt.Errorf("%w: key is disabled or exhausted, or its limit differs", ErrNotGranted)
	}
	granted := min(size, uint64(limit-allocated))

	res, err := tx.ExecContext(ctx, a.record, int64(granted), id, limit, int64(granted))
	if err != nil {
		return 0, fmt.Errorf("reseal/mysql: record: %w", err)
	}
	switch n, err := res.RowsAffected(); {
	case err != nil:
		return 0, fmt.Errorf("reseal/mysql: record: %w", err)
	case n != 1:
		return 0, fmt.Errorf("reseal/mysql: recording changed %d rows, want 1", n)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("reseal/mysql: commit: %w", err)
	}
	a.mark.raise(keyID, allocated+int64(granted))
	return granted, nil
}
