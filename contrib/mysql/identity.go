package mysql

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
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
	// identityServer tells whether the server that answers is read-only,
	// as a replica is, and whether it writes every commit through to disk:
	// the redo log at each commit, and the binary log, which a crash
	// recovery and the replicas follow, when it is on.
	identityServer = "SELECT (@@global.read_only OR @@global.super_read_only OR @@global.innodb_read_only), (@@global.innodb_flush_log_at_trx_commit = 1 AND (NOT @@global.log_bin OR @@global.sync_binlog = 1))"
)

// IdentityStore records in MySQL which key each real key ID seals with,
// for all processes that use the table of [IdentitySchema]. It implements
// managed.KeyIdentityStore and is safe for concurrent use.
//
// The table holds fingerprints of real keys, never keys; see
// managed.KeyIdentityStore for what a fingerprint reveals. Give the
// account of the store SELECT and INSERT on the table and nothing else,
// and connect it to the source server.
//
// An Engine remembers an identity the store confirmed and does not ask
// again, so a confirmation has to outlast a crash of the server. Claim
// therefore runs a transaction of its own, with or without autocommit on
// the connection, and confirms only what is committed on a server that
// writes every commit through to disk. A record that is lost all the
// same, with a failover to a replica that was behind or a restore, is
// written again by the next process that starts, with the key it holds
// then: before writers resume after either, compare the table with the
// one the old source had, or stop sealing with the real keys in use.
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
// recorded so already. It runs one short Read Committed transaction of
// its own and succeeds only after the commit succeeded: on any error,
// including a commit whose outcome is unknown, the identity is not
// confirmed.
//
// It fails with managed.ErrKeyIdentityConflict when keyID is recorded with
// another fingerprint, or the fingerprint with another real key ID, and
// records nothing then. It fails with [ErrNotPrimary] when the server is
// read-only, with [ErrNotDurable] when the server does not write every
// commit through to disk, with [ErrUnusableTable] when the name of the
// table resolves to a temporary table, a view or a table that is not
// InnoDB, and with [ErrInvalidArgument] for an ID the table cannot hold;
// other errors wrap the driver's error.
func (s *IdentityStore) Claim(ctx context.Context, keyID string, fingerprint [32]byte) error {
	if keyID == "" || len(keyID) > maxKeyID {
		return fmt.Errorf("%w: key ID must be 1 to %d bytes", ErrInvalidArgument, maxKeyID)
	}
	// A transaction of its own: every statement resolves the name to the
	// same table, the read sees committed rows and the row of this
	// transaction only, and the commit is this call's, whatever the
	// connection does with statements outside a transaction.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("reseal/mysql: claim a key identity: begin: %w", err)
	}
	// After a successful Commit this is a no-op.
	defer func() { _ = tx.Rollback() }()
	if err := s.opts.usable(ctx, tx, "encryption_key_identities"); err != nil {
		return err
	}
	var readOnly, durable int64
	if err := tx.QueryRowContext(ctx, identityServer).Scan(&readOnly, &durable); err != nil {
		return fmt.Errorf("reseal/mysql: claim a key identity: %w", err)
	}
	// What is written to a replica does not reach the other writers, and
	// a commit that a crash can lose confirms nothing.
	if readOnly != 0 {
		return ErrNotPrimary
	}
	if durable != 1 {
		return fmt.Errorf("%w: innodb_flush_log_at_trx_commit and sync_binlog must be 1", ErrNotDurable)
	}
	// Bytes, not text: the columns are binary.
	id := []byte(keyID)
	// Two claims at the same time can both pass the condition; the keys of
	// the table then refuse one of them. What is recorded decides.
	_, insertErr := tx.ExecContext(ctx, s.claim, id, fingerprint[:], id, fingerprint[:])
	// Rows never change, so a row another transaction committed holds from
	// here on; the row of this transaction holds once it is committed.
	var rows, recorded int
	if err := tx.QueryRowContext(ctx, s.read, id, fingerprint[:], id, fingerprint[:]).Scan(&rows, &recorded); err != nil {
		return errors.Join(fmt.Errorf("reseal/mysql: claim a key identity: %w", err), insertErr)
	}
	switch {
	case recorded == 1:
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("reseal/mysql: claim a key identity: commit: %w", err)
		}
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
