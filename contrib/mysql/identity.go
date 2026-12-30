package mysql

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
// one statement per element, to be run in order, once, when the database
// is set up.
var IdentitySchema = statements(identitySchema)

const (
	// claimIdentity records the pair unless the real key ID or the
	// fingerprint is recorded.
	claimIdentity = "INSERT INTO encryption_key_identities (key_id, fingerprint) SELECT ?, ? FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM encryption_key_identities WHERE key_id = ? OR fingerprint = ?)"
	// readIdentity counts the rows of the real key ID or the fingerprint,
	// and those of the pair, after the insert.
	readIdentity = "SELECT COUNT(*), COALESCE(SUM(key_id = ? AND fingerprint = ?), 0) FROM encryption_key_identities WHERE key_id = ? OR fingerprint = ?"
)

// IdentityStore records in MySQL which key each real key ID seals with,
// for all processes that use the table of [IdentitySchema]. It implements
// managed.KeyIdentityStore and is safe for concurrent use.
//
// The table holds fingerprints of real keys, never keys; see
// managed.KeyIdentityStore for what a fingerprint reveals. Give the
// account of the store SELECT and INSERT on the table and nothing else,
// and connect it to the source server.
type IdentityStore struct {
	db          *sql.DB
	opts        options
	claim, read string
}

var _ managed.KeyIdentityStore = (*IdentityStore)(nil)

// NewIdentityStore returns a store that uses the table of [IdentitySchema]
// through db, in the database of [InDatabase] when that option is given.
func NewIdentityStore(db *sql.DB, opts ...Option) (*IdentityStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: nil database", ErrInvalidArgument)
	}
	o, err := apply(opts)
	if err != nil {
		return nil, err
	}
	return &IdentityStore{db: db, opts: o, claim: o.in(claimIdentity), read: o.in(readIdentity)}, nil
}

// Claim records that keyID has the fingerprint, and succeeds when it is
// recorded so already. It fails with managed.ErrKeyIdentityConflict when
// keyID is recorded with another fingerprint, or the fingerprint with
// another real key ID, and records nothing then. It fails with
// [ErrUnusableTable] when the name of the table resolves to a temporary
// table, a view or a table that is not InnoDB, and with
// [ErrInvalidArgument] for an ID the table cannot hold; other errors wrap
// the driver's error.
func (s *IdentityStore) Claim(ctx context.Context, keyID string, fingerprint [32]byte) error {
	if keyID == "" || len(keyID) > maxKeyID {
		return fmt.Errorf("%w: key ID must be 1 to %d bytes", ErrInvalidArgument, maxKeyID)
	}
	// One connection: every statement resolves the name to the same table.
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("reseal/mysql: claim a key identity: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := s.opts.usable(ctx, conn, "encryption_key_identities"); err != nil {
		return err
	}
	// Bytes, not text: the columns are binary.
	id := []byte(keyID)
	// Two claims at the same time can both pass the condition; the keys of
	// the table then refuse one of them. What is recorded decides.
	_, insertErr := conn.ExecContext(ctx, s.claim, id, fingerprint[:], id, fingerprint[:])
	// Rows never change, so what this reads holds from here on.
	var rows, recorded int
	if err := conn.QueryRowContext(ctx, s.read, id, fingerprint[:], id, fingerprint[:]).Scan(&rows, &recorded); err != nil {
		return fmt.Errorf("reseal/mysql: claim a key identity: %w", err)
	}
	switch {
	case recorded == 1:
		return nil
	case rows > 0:
		return managed.ErrKeyIdentityConflict
	case insertErr != nil:
		return fmt.Errorf("reseal/mysql: claim a key identity: %w", insertErr)
	default:
		// Not reachable: the insert reported no error and left no row.
		return fmt.Errorf("reseal/mysql: claim a key identity: the identity was not recorded")
	}
}
