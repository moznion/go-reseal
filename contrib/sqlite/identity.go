package sqlite

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"

	"github.com/moznion/go-reseal/managed"
)

//go:embed identity_schema.sql
var identitySchema string

// IdentitySchema is the DDL of the table an IdentityStore uses, with the
// triggers that keep a recorded identity from being changed or deleted:
// one statement per element, to be run in order, once.
var IdentitySchema = statements(identitySchema)

// IdentityStore records in a SQLite file which key each real key ID seals
// with, for all processes that use the table of [IdentitySchema]. It
// implements managed.KeyIdentityStore and is safe for concurrent use.
//
// The table holds fingerprints of real keys, never keys; see
// managed.KeyIdentityStore for what a fingerprint reveals.
//
// An Engine remembers an identity the store confirmed and does not ask
// again, so a confirmation has to outlast a crash and a loss of power.
// Claim reports an identity as recorded only after the commit, and, as
// the Allocator does, sets PRAGMA synchronous to EXTRA and PRAGMA
// fullfsync on its connection before it, whatever the pool was opened
// with, and refuses a file without a journal on disk. It refuses a
// connection with PRAGMA read_uncommitted on with [ErrReadUncommitted].
type IdentityStore struct {
	db *sql.DB
}

var _ managed.KeyIdentityStore = (*IdentityStore)(nil)

// NewIdentityStore returns a store that uses the table of [IdentitySchema]
// through db.
func NewIdentityStore(db *sql.DB) (*IdentityStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: nil database", ErrInvalidArgument)
	}
	return &IdentityStore{db: db}, nil
}

// Claim records that keyID has the fingerprint, and succeeds when it is
// recorded so already. It fails with managed.ErrKeyIdentityConflict when
// keyID is recorded with another fingerprint, or the fingerprint with
// another real key ID, and records nothing then. It fails with
// [ErrInvalidArgument] for an ID the table cannot hold; other errors wrap
// the driver's error.
func (s *IdentityStore) Claim(ctx context.Context, keyID string, fingerprint [32]byte) error {
	const what = "claim a key identity"
	if err := checkWrappedKeyID(keyID); err != nil {
		return err
	}
	conn, err := committedConn(ctx, s.db, what)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := durable(ctx, conn); err != nil {
		return err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("reseal/sqlite: %s: %w", what, err)
	}
	// After a commit this does nothing.
	defer func() { _ = tx.Rollback() }()
	// The first statement writes, so the transaction holds the write lock
	// from here to its commit and no other claim comes between.
	if _, err := tx.ExecContext(ctx, "INSERT INTO main.encryption_key_identities (key_id, fingerprint) SELECT ?, ? WHERE NOT EXISTS (SELECT 1 FROM main.encryption_key_identities WHERE key_id = ? OR fingerprint = ?)", keyID, fingerprint[:], keyID, fingerprint[:]); err != nil {
		return fmt.Errorf("reseal/sqlite: %s: %w", what, err)
	}
	var recorded int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM main.encryption_key_identities WHERE key_id = ? AND fingerprint = ?", keyID, fingerprint[:]).Scan(&recorded); err != nil {
		return fmt.Errorf("reseal/sqlite: %s: %w", what, err)
	}
	if recorded != 1 {
		return managed.ErrKeyIdentityConflict
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("reseal/sqlite: %s: %w", what, err)
	}
	return nil
}
