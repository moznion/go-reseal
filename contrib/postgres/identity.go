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
// recorded so already. It fails with managed.ErrKeyIdentityConflict when
// keyID is recorded with another fingerprint, or the fingerprint with
// another real key ID, and records nothing then. It fails with
// [ErrNotPermanent] when the table is a temporary or an unlogged one, and
// with [ErrInvalidArgument] for an ID the table cannot hold; other errors
// wrap the driver's error.
func (s *IdentityStore) Claim(ctx context.Context, keyID string, fingerprint [32]byte) error {
	if keyID == "" || !utf8.ValidString(keyID) || strings.ContainsRune(keyID, 0) {
		return fmt.Errorf("%w: a real key ID must be non-empty UTF-8 without NUL", ErrInvalidArgument)
	}
	// One connection: both statements resolve the name to the same table.
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("reseal/postgres: claim a key identity: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, s.claim, keyID, fingerprint[:]); err != nil {
		return fmt.Errorf("reseal/postgres: claim a key identity: %w", err)
	}
	// Rows never change, so what this reads holds from here on.
	var (
		permanent sql.NullBool
		recorded  int
	)
	if err := conn.QueryRowContext(ctx, s.read, keyID, fingerprint[:]).Scan(&permanent, &recorded); err != nil {
		return fmt.Errorf("reseal/postgres: claim a key identity: %w", err)
	}
	if !permanent.Bool {
		return ErrNotPermanent
	}
	if recorded != 1 {
		return managed.ErrKeyIdentityConflict
	}
	return nil
}
