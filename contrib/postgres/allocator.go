// Package postgres provides PostgreSQL-backed pieces for reseal's managed
// package. It is a separate module so that the reseal core stays free of
// database dependencies.
//
// The package uses database/sql only and works with any PostgreSQL driver.
// The optional notifier, which needs a connection of
// github.com/jackc/pgx/v5, is the separate module pgxnotifier; this module
// does not require pgx.
//
// # Usage allocator
//
// [Allocator] implements managed.UsageAllocator on the table defined by
// [Schema]. The table is the durable record of how many usage slots of each
// real key were handed out. Every writer of a real key must use the same
// table, and the database must not lose committed allocations or be rolled
// back to an older state; after a fail-over or a restore that cannot
// guarantee this, stop encrypting with the affected keys and switch to new
// ones. A commit must be on disk before the server acknowledges it. The
// Allocator sets synchronous_commit for each of its transactions, so that
// the commit waits for the disk and for the synchronous standbys whatever
// the role or the database sets, and refuses a server that runs with fsync
// off with [ErrNotDurable] and one in recovery with [ErrNotPrimary]. It
// cannot see whether the server has synchronous standbys
// (synchronous_standby_names): without them, a fail-over to a standby that
// is behind loses allocations whose slots were already handed out.
//
// The Allocator remembers the highest record it saw committed for each
// real key. When the record shows less, after a restore or a fail-over
// that lost commits, it grants nothing more for the key and reports
// [ErrRecordWentBack]. This finds only what the running process saw: a
// process that starts after the record went back, and slots another
// process handed out, are not covered.
// With synchronous replication, a commit whose wait for the standby was
// cancelled is acknowledged without the standby having it: do not let the
// Allocator's role cancel its own statements, and treat a fail-over after
// such a warning like one that lost allocations.
//
// # One table for all writers
//
// Every connection of every writer must resolve encryption_key_usage to the
// same table. Writers that resolve different tables draw on separate
// records, and the same real key is then used beyond its limit.
//
// With the option [InSchema] the statements of an Allocator, a KeyStore or
// a WrappedKeyStore name their tables in one schema. Such a name does not
// depend on the search_path, and no temporary table stands in for it: use
// the option wherever the schema is known when the program is written.
//
// Without it the statements name the tables without a schema: pin one
// trusted schema as the search_path in the connection settings (the DSN or
// the role's configuration), so that it also holds after a reconnect, and
// do not let the role create tables in a schema that comes earlier in the
// path. A temporary table comes before every schema of the search_path,
// whatever the setting: use pools that run no other statements, and revoke
// TEMPORARY on the database from their roles.
//
// Either way the Allocator and the KeyStore use a table only when it is a
// permanent one: a temporary table that the name resolves to, or an
// unlogged table, which a crash empties, is answered like a table without
// rows. The WrappedKeyStore fails with [ErrNotPermanent] for such a table.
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
// # Trust boundary
//
// The Allocator runs UPDATE on the table directly. The triggers of [Schema]
// refuse the statements that would hand out slots a second time by mistake:
// lowering allocated, changing the key ID or the limit of a row, deleting a
// row and truncating the table. They do not stop a role that may disable
// or drop them, or that raises allocated to block a key.
// [Allocator.CheckAccount] reports such a role, and guards that are missing
// or disabled; call it when the component starts. Run the Allocator only in a component
// that is trusted with the usage record — the process that holds the keys, or
// an allocation service — and give no other role write access to the table.
// A pool of its own does not separate privileges; it only keeps a business
// workload that exhausts its pool from blocking refills, which is why a
// small dedicated pool is still recommended.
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
// before they refresh again. If the restore also set back the usage record,
// raising revisions does not recover the slots already handed out: as
// described for the Allocator, stop encrypting with the affected real keys
// and switch to new ones before writing resumes.
//
// # Errors
//
// Errors other than the classes below wrap the driver's error, which can
// contain connection or SQL details. They are meant for the operator's logs
// of the trusted component. managed.UsageBudget and managed.Engine do not
// pass them on; a caller that uses the Allocator or the KeyStore directly
// must treat them as sensitive.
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

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"math"
)

// Schema is the DDL of the table the Allocator uses, with the triggers that
// keep its record from going back. Run it once when the database is set up;
// the Allocator never creates or alters the table.
//
//go:embed schema.sql
var Schema string

// Error classes of this package, for use with [errors.Is].
var (
	// ErrInvalidArgument reports a nil database, an empty key ID, a declared
	// limit outside 1 to 2^32 or a size outside 1 to 2^63-1.
	ErrInvalidArgument = errors.New("reseal/postgres: invalid argument")
	// ErrNotGranted reports that the database granted nothing: the key has
	// no row, is disabled, has reached its limit, or is recorded with a
	// limit other than the declared one, or the connection resolves the
	// table to a temporary or unlogged one.
	ErrNotGranted = errors.New("reseal/postgres: no usage slot granted")
	// ErrNotDurable reports that the server does not write commits through
	// to disk (fsync is off), or that the transaction could not be made to
	// wait for its commit: slots of a commit that a crash can lose must
	// not be handed out.
	ErrNotDurable = errors.New("reseal/postgres: commits are not durable")
	// ErrRecordWentBack reports that the usage record of the key shows
	// fewer allocated slots than this process saw committed: the database
	// was restored to an older state or lost commits. Slots that were
	// handed out would be handed out again, so the Allocator grants nothing
	// for the key until the process ends. Stop encrypting with the key and
	// switch to a new one.
	ErrRecordWentBack = errors.New("reseal/postgres: the usage record went back")
)

// maxLimit is the highest limit a real key can have: 2^32 encryptions.
const maxLimit = 1 << 32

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

// allocate locks the row of the key, grants the requested size or what is
// left of the limit, and returns the granted number. It returns no row when
// the key is unknown, disabled or exhausted, or when the declared limit ($3)
// is not the recorded one. The comparison reads the locked row, so it holds
// for the grant. It also returns no row when the name resolves to a table
// that is not permanent: a temporary table, which comes before every schema
// of the search_path, or an unlogged one, which a crash empties.
const allocate = `
WITH grant_size AS (
    SELECT key_id, LEAST($2::bigint, max_encryptions - allocated) AS n
    FROM encryption_key_usage
    WHERE key_id = $1 AND enabled AND $2::bigint > 0
      AND max_encryptions = $3::bigint
      AND allocated < max_encryptions
      AND (SELECT c.relpersistence FROM pg_catalog.pg_class AS c
           WHERE c.oid = 'encryption_key_usage'::pg_catalog.regclass) = 'p'
    FOR UPDATE
)
UPDATE encryption_key_usage AS u
SET allocated = u.allocated + g.n
FROM grant_size AS g
WHERE u.key_id = g.key_id
RETURNING g.n, u.allocated`

// Allocator records usage slots in PostgreSQL. It is safe for concurrent use.
type Allocator struct {
	db                *sql.DB
	allocate, account string
	mark              watermark
}

// NewAllocator returns an Allocator that uses db. Every connection of db must
// resolve encryption_key_usage to the one table all writers share: name its
// schema with [InSchema], or see the package documentation for what the
// search_path has to guarantee otherwise.
func NewAllocator(db *sql.DB, opts ...Option) (*Allocator, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: db is nil", ErrInvalidArgument)
	}
	o, err := apply(opts)
	if err != nil {
		return nil, err
	}
	return &Allocator{db: db, allocate: o.in(allocate), account: o.in(account)}, nil
}

// Allocate records up to size more slots for keyID and returns the number
// recorded, which is at least 1 and at most size. It grants only when
// maxEncryptions, the limit the caller's ledger declares, equals the limit
// recorded for the key.
//
// It runs one short Read Committed transaction of its own and returns a
// number only after the commit succeeded. The transaction sets
// synchronous_commit so that its commit waits for the disk, and for the
// synchronous standbys of the server. On any error — including a commit
// whose outcome is unknown — the caller must not use slots from this call;
// the database may have recorded them, and they are then lost.
//
// It returns ErrNotGranted when the key is unknown, disabled or exhausted, or
// when the limits differ, [ErrNotPrimary] when the server is in recovery,
// [ErrNotDurable] when the server runs with fsync off, and
// [ErrRecordWentBack] when the record of the key shows fewer slots than
// this Allocator saw committed, from then on for every call. Other errors wrap the driver's error and can
// contain connection or SQL details.
func (a *Allocator) Allocate(ctx context.Context, keyID string, maxEncryptions, size uint64) (uint64, error) {
	if keyID == "" {
		return 0, fmt.Errorf("%w: key ID is empty", ErrInvalidArgument)
	}
	if maxEncryptions < 1 || maxEncryptions > maxLimit {
		return 0, fmt.Errorf("%w: declared limit must be 1 to 2^32", ErrInvalidArgument)
	}
	if size < 1 || size > math.MaxInt64 {
		return 0, fmt.Errorf("%w: size must be 1 to 2^63-1", ErrInvalidArgument)
	}
	if a.mark.wentBack(keyID) {
		return 0, ErrRecordWentBack
	}
	tx, err := a.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, fmt.Errorf("reseal/postgres: begin: %w", err)
	}
	// After a successful Commit this is a no-op.
	defer func() { _ = tx.Rollback() }()

	var synchronous, fsync string
	var recovery bool
	if err := tx.QueryRowContext(ctx, prepare).Scan(&synchronous, &fsync, &recovery); err != nil {
		return 0, fmt.Errorf("reseal/postgres: prepare: %w", err)
	}
	// A standby's record can be behind the primary's.
	if recovery {
		return 0, ErrNotPrimary
	}
	if fsync != "on" {
		return 0, fmt.Errorf("%w: fsync is %s", ErrNotDurable, fsync)
	}
	if synchronous != "on" && synchronous != "remote_apply" {
		return 0, fmt.Errorf("%w: synchronous_commit is %s", ErrNotDurable, synchronous)
	}

	var granted, allocated int64
	switch err := tx.QueryRowContext(ctx, a.allocate, keyID, int64(size), int64(maxEncryptions)).Scan(&granted, &allocated); {
	case errors.Is(err, sql.ErrNoRows):
		return 0, fmt.Errorf("%w: key is unknown, disabled or exhausted, its limit differs, or the table is not a permanent one", ErrNotGranted)
	case err != nil:
		return 0, fmt.Errorf("reseal/postgres: allocate: %w", err)
	}
	if granted < 1 || uint64(granted) > size {
		return 0, fmt.Errorf("reseal/postgres: database granted %d slots for a request of %d", granted, size)
	}
	// What the locked row held before the grant.
	if a.mark.check(keyID, allocated-granted) {
		return 0, ErrRecordWentBack
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("reseal/postgres: commit: %w", err)
	}
	a.mark.raise(keyID, allocated)
	return uint64(granted), nil
}
