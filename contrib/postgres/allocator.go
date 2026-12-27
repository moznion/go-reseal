// Package postgres provides PostgreSQL-backed pieces for reseal's managed
// package. It is a separate module so that the reseal core stays free of
// database dependencies; it uses database/sql only and works with any
// PostgreSQL driver.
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
// Use a small connection pool of its own for the allocator, separate from the
// application's, so that a business workload that exhausts its pool cannot
// block refills.
package postgres

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"math"
)

// Schema is the DDL of the table the Allocator uses. Run it once when the
// database is set up; the Allocator never creates or alters the table.
//
//go:embed schema.sql
var Schema string

// Error classes of this package, for use with [errors.Is].
var (
	// ErrInvalidArgument reports a nil database, an empty key ID or a size
	// outside 1 to 2^63-1.
	ErrInvalidArgument = errors.New("reseal/postgres: invalid argument")
	// ErrNotGranted reports that the database granted nothing: the key has
	// no row, is disabled, or has reached its limit.
	ErrNotGranted = errors.New("reseal/postgres: no usage slot granted")
)

// allocate locks the row of the key, grants the requested size or what is
// left of the limit, and returns the granted number. It returns no row when
// the key is unknown, disabled or exhausted.
const allocate = `
WITH grant_size AS (
    SELECT key_id, LEAST($2::bigint, max_encryptions - allocated) AS n
    FROM encryption_key_usage
    WHERE key_id = $1 AND enabled AND $2::bigint > 0
      AND allocated < max_encryptions
    FOR UPDATE
)
UPDATE encryption_key_usage AS u
SET allocated = u.allocated + g.n
FROM grant_size AS g
WHERE u.key_id = g.key_id
RETURNING g.n`

// Allocator records usage slots in PostgreSQL. It is safe for concurrent use.
type Allocator struct {
	db *sql.DB
}

// NewAllocator returns an Allocator that uses db. The table of Schema must
// exist in the search path of its connections.
func NewAllocator(db *sql.DB) (*Allocator, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: db is nil", ErrInvalidArgument)
	}
	return &Allocator{db: db}, nil
}

// Allocate records up to size more slots for keyID and returns the number
// recorded, which is at least 1 and at most size.
//
// It runs one short Read Committed transaction of its own and returns a
// number only after the commit succeeded. On any error — including a commit
// whose outcome is unknown — the caller must not use slots from this call;
// the database may have recorded them, and they are then lost.
//
// It returns ErrNotGranted when the key is unknown, disabled or exhausted.
func (a *Allocator) Allocate(ctx context.Context, keyID string, size uint64) (uint64, error) {
	if keyID == "" {
		return 0, fmt.Errorf("%w: key ID is empty", ErrInvalidArgument)
	}
	if size < 1 || size > math.MaxInt64 {
		return 0, fmt.Errorf("%w: size must be 1 to 2^63-1", ErrInvalidArgument)
	}
	tx, err := a.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, fmt.Errorf("reseal/postgres: begin: %w", err)
	}
	// After a successful Commit this is a no-op.
	defer func() { _ = tx.Rollback() }()

	var granted int64
	switch err := tx.QueryRowContext(ctx, allocate, keyID, int64(size)).Scan(&granted); {
	case errors.Is(err, sql.ErrNoRows):
		return 0, fmt.Errorf("%w: key is unknown, disabled or exhausted", ErrNotGranted)
	case err != nil:
		return 0, fmt.Errorf("reseal/postgres: allocate: %w", err)
	}
	if granted < 1 || uint64(granted) > size {
		return 0, fmt.Errorf("reseal/postgres: database granted %d slots for a request of %d", granted, size)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("reseal/postgres: commit: %w", err)
	}
	return uint64(granted), nil
}
