package postgres

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/moznion/go-reseal/managed"
)

// IdentitySchema is the DDL of the table an IdentityStore uses, with the
// triggers that keep a recorded identity from being changed or deleted.
// Run it once when the database is set up.
//
//go:embed identity_schema.sql
var IdentitySchema string

// permanentIdentities tells whether the name of the table resolves to a
// permanent table on the connection that evaluates it.
const permanentIdentities = "(SELECT c.relpersistence = 'p' FROM pg_catalog.pg_class AS c WHERE c.oid = 'encryption_key_identities'::pg_catalog.regclass)"

const (
	// claimIdentity records the pair unless the real key ID or the
	// fingerprint is recorded, in a permanent table only.
	claimIdentity = "INSERT INTO encryption_key_identities (key_id, fingerprint) SELECT $1, $2 WHERE " + permanentIdentities + " ON CONFLICT DO NOTHING"
	// readIdentity tells whether the pair is recorded, after the insert:
	// one row in every case.
	readIdentity = "SELECT " + permanentIdentities + ", (SELECT pg_catalog.count(*) FROM encryption_key_identities WHERE key_id = $1 AND fingerprint = $2)"
)

// IdentityStore records in PostgreSQL which key each real key ID seals
// with, for all processes that use the table of [IdentitySchema]. It
// implements managed.KeyIdentityStore and is safe for concurrent use.
//
// The table holds fingerprints of real keys, never keys; see
// managed.KeyIdentityStore for what a fingerprint reveals. Give the role of
// the store SELECT and INSERT on the table and nothing else.
//
// An Engine remembers an identity the store confirmed and does not ask
// again, so a confirmation has to outlast a crash of the server. Claim
// therefore sets synchronous_commit for its transaction as the Allocator
// does, so that its commit waits for the disk and for the synchronous
// standbys whatever the role, the database or the session sets, and
// refuses a server that runs with fsync off or is in recovery. A record
// that is lost all the same, with a failover to a standby that was behind
// or a restore, is written again by the next process that starts, with the
// key it holds then: before writers resume after either, compare the table
// with the one the old primary had, or stop sealing with the real keys in
// use.
type IdentityStore struct {
	db          *sql.DB
	claim, read string
}

var _ managed.KeyIdentityStore = (*IdentityStore)(nil)

// NewIdentityStore returns a store that uses the table of [IdentitySchema]
// through db, in the schema of [InSchema] when that option is given.
func NewIdentityStore(db *sql.DB, opts ...Option) (*IdentityStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: nil database", ErrInvalidArgument)
	}
	o, err := apply(opts)
	if err != nil {
		return nil, err
	}
	return &IdentityStore{db: db, claim: o.in(claimIdentity), read: o.in(readIdentity)}, nil
}

// Claim records that keyID has the fingerprint, and succeeds when it is
// recorded so already. It runs one short Read Committed transaction of
// its own and succeeds only after the commit succeeded: on any error,
// including a commit whose outcome is unknown, the identity is not
// confirmed.
//
// It fails with managed.ErrKeyIdentityConflict when keyID is recorded with
// another fingerprint, or the fingerprint with another real key ID, and
// records nothing then. It fails with [ErrNotPrimary] when the server is
// in recovery, with [ErrNotDurable] when the server runs with fsync off,
// with [ErrNotPermanent] when the table is a temporary or an unlogged one,
// and with [ErrInvalidArgument] for an ID the table cannot hold; other
// errors wrap the driver's error.
func (s *IdentityStore) Claim(ctx context.Context, keyID string, fingerprint [32]byte) error {
	if keyID == "" || !utf8.ValidString(keyID) || strings.ContainsRune(keyID, 0) {
		return fmt.Errorf("%w: a real key ID must be non-empty UTF-8 without NUL", ErrInvalidArgument)
	}
	// A transaction of its own: both statements resolve the name to the
	// same table, and the commit is made to wait for the disk.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("reseal/postgres: claim a key identity: begin: %w", err)
	}
	// After a successful Commit this is a no-op.
	defer func() { _ = tx.Rollback() }()
	var synchronous, fsync string
	var recovery bool
	if err := tx.QueryRowContext(ctx, prepare).Scan(&synchronous, &fsync, &recovery); err != nil {
		return fmt.Errorf("reseal/postgres: claim a key identity: prepare: %w", err)
	}
	if recovery {
		return ErrNotPrimary
	}
	// A commit that a crash can lose confirms nothing.
	if fsync != "on" {
		return fmt.Errorf("%w: fsync is %s", ErrNotDurable, fsync)
	}
	if synchronous != "on" && synchronous != "remote_apply" {
		return fmt.Errorf("%w: synchronous_commit is %s", ErrNotDurable, synchronous)
	}
	if _, err := tx.ExecContext(ctx, s.claim, keyID, fingerprint[:]); err != nil {
		return fmt.Errorf("reseal/postgres: claim a key identity: %w", err)
	}
	// Rows never change, so a row another transaction committed holds from
	// here on; the row of this transaction holds once it is committed.
	var (
		permanent sql.NullBool
		recorded  int
	)
	if err := tx.QueryRowContext(ctx, s.read, keyID, fingerprint[:]).Scan(&permanent, &recorded); err != nil {
		return fmt.Errorf("reseal/postgres: claim a key identity: %w", err)
	}
	if !permanent.Bool {
		return ErrNotPermanent
	}
	if recorded != 1 {
		return managed.ErrKeyIdentityConflict
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("reseal/postgres: claim a key identity: commit: %w", err)
	}
	return nil
}
