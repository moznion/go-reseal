package postgres

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// WrappedKeySchema is the DDL of the table a WrappedKeyStore uses, with the
// triggers that keep its rows from being changed or deleted. Run it once. A program that keeps its wrapped keys elsewhere
// does not need it.
//
//go:embed wrapped_keys_schema.sql
var WrappedKeySchema string

// Errors of a WrappedKeyStore, for use with [errors.Is].
var (
	// ErrNoWrappedKey reports that no wrapped key is stored for the real
	// key ID.
	ErrNoWrappedKey = errors.New("reseal/postgres: no wrapped key")
	// ErrWrappedKeyExists reports that a wrapped key is stored for the
	// real key ID already. Add never replaces it.
	ErrWrappedKeyExists = errors.New("reseal/postgres: the real key ID has a wrapped key")
	// ErrNotPermanent reports that the table is a temporary or an unlogged
	// one. A temporary table ends with its session, and a crash empties an
	// unlogged table: a wrapped key stored there, the only copy of its real
	// key, would be lost.
	ErrNotPermanent = errors.New("reseal/postgres: the table is not a permanent table")
	// ErrWrappedKeyTooLarge reports that the newest wrapped key has more
	// than 65536 bytes. Load does not fetch it from the database.
	ErrWrappedKeyTooLarge = errors.New("reseal/postgres: the stored wrapped key is too large")
	// ErrWrappedKeyChanged reports that the newest wrapped key is not the
	// one Replace was told to replace, or that none is stored.
	ErrWrappedKeyChanged = errors.New("reseal/postgres: the stored wrapped key is another one")
)

// WrappedKeyStore keeps wrapped real keys in PostgreSQL: for each real key
// ID the form of the key that a key management service encrypted, as
// contrib/awskms produces it. A wrapped key is the only copy of its real
// key, so the store only adds rows: wrapping a key again adds its new
// wrapped key and keeps every earlier one, and no statement changes or
// deletes a row. It does not interpret the bytes and is safe for concurrent
// use.
//
// The store is one place to keep wrapped keys, not the required one: a
// provider of real keys takes any function with the signature of Load.
//
// A wrapped key is not secret without the service that unwraps it, and the
// service checks which real key ID it belongs to. Load may therefore read
// from a replica; a replica that is behind does not have a new key yet.
//
// Add and Replace run in a transaction of their own and report success
// only after its commit. They are as durable as that commit: a database
// that acknowledges a commit before it is on disk can lose a wrapped key
// that was reported as stored.
type WrappedKeyStore struct {
	db                            *sql.DB
	load, add, replace, permanent string
}

// The statements name the schema of every operator, as loadKeySets does, and
// options.in puts the schema before the name of the table. loadWrappedKey
// leaves out a wrapped key above maxWrappedKeyBytes, so that whoever can add
// a row cannot exhaust the memory of the processes that load it.
const (
	loadWrappedKey = "SELECT " + permanentWrappedKeys + ", n.fits, CASE WHEN n.fits THEN n.wrapped_key END FROM (SELECT 1) AS one LEFT JOIN (SELECT wrapped_key, pg_catalog.octet_length(wrapped_key) OPERATOR(pg_catalog.<=) 65536 AS fits" +
		" FROM encryption_wrapped_keys WHERE key_id OPERATOR(pg_catalog.=) $1 ORDER BY wrapping DESC LIMIT 1) AS n ON true"
	addWrappedKey     = "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) SELECT $1, 1, $2 WHERE NOT EXISTS (SELECT 1 FROM encryption_wrapped_keys WHERE key_id OPERATOR(pg_catalog.=) $1) ON CONFLICT DO NOTHING"
	replaceWrappedKey = "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) SELECT l.key_id, l.wrapping OPERATOR(pg_catalog.+) 1, $3 FROM encryption_wrapped_keys AS l WHERE l.key_id OPERATOR(pg_catalog.=) $1 AND l.wrapped_key OPERATOR(pg_catalog.=) $2 AND NOT EXISTS (SELECT 1 FROM encryption_wrapped_keys AS n WHERE n.key_id OPERATOR(pg_catalog.=) l.key_id AND n.wrapping OPERATOR(pg_catalog.>) l.wrapping) ON CONFLICT DO NOTHING"
)

// maxWrappedKeyBytes is the largest wrapped key of the store, as in
// loadWrappedKey and in [WrappedKeySchema]. A key management service needs
// far less for a key of 32 bytes.
const maxWrappedKeyBytes = 65536

// NewWrappedKeyStore returns a store that uses the table of
// [WrappedKeySchema] through db. The option [InSchema] is required and names
// the schema of the table; without it NewWrappedKeyStore fails with
// [ErrInvalidArgument].
func NewWrappedKeyStore(db *sql.DB, opts ...Option) (*WrappedKeyStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: nil database", ErrInvalidArgument)
	}
	o, err := apply(opts)
	if err != nil {
		return nil, err
	}
	return &WrappedKeyStore{db: db, load: o.in(loadWrappedKey), add: o.in(addWrappedKey), replace: o.in(replaceWrappedKey), permanent: o.in("SELECT " + permanentWrappedKeys)}, nil
}

// Load returns the newest wrapped key of a real key ID. It fails with
// [ErrNoWrappedKey] when none is stored, with [ErrWrappedKeyTooLarge] when
// it has more than 65536 bytes, with [ErrNotPermanent] when the table is not
// a permanent one and with [ErrInvalidArgument] for an ID the
// table cannot hold; other errors wrap the driver's error.
func (s *WrappedKeyStore) Load(ctx context.Context, keyID string) ([]byte, error) {
	if err := checkWrappedKeyID(keyID); err != nil {
		return nil, err
	}
	// One row in every case: whether the table is permanent, whether the
	// newest wrapped key is within the limit, or NULL when there is none, and
	// the wrapped key if it is.
	var (
		permanent, fits sql.NullBool
		wrapped         []byte
	)
	err := s.db.QueryRowContext(ctx, s.load, keyID).Scan(&permanent, &fits, &wrapped)
	if err != nil {
		return nil, fmt.Errorf("reseal/postgres: load a wrapped key: %w", err)
	}
	if !permanent.Bool {
		return nil, ErrNotPermanent
	}
	if fits.Valid && !fits.Bool {
		return nil, ErrWrappedKeyTooLarge
	}
	if len(wrapped) == 0 {
		return nil, ErrNoWrappedKey
	}
	return wrapped, nil
}

// Add stores the wrapped key of a real key ID that has none. It fails with
// [ErrWrappedKeyExists] when one is stored, whatever its bytes, and leaves
// that one as it is. It fails with [ErrInvalidArgument] for a wrapped key
// that is empty or has more than 65536 bytes, and for an ID the table cannot
// hold.
func (s *WrappedKeyStore) Add(ctx context.Context, keyID string, wrapped []byte) error {
	if err := checkWrappedKeyID(keyID); err != nil {
		return err
	}
	if err := checkWrappedKey(wrapped); err != nil {
		return err
	}
	return s.insert(ctx, "add a wrapped key", ErrWrappedKeyExists, s.add, keyID, wrapped)
}

// Replace adds replacement as the newest wrapped key of the real key ID:
// the same real key, wrapped again. old is the wrapped key Load returns
// now; Replace fails with [ErrWrappedKeyChanged] when it is not, and adds
// nothing then. When two administrators replace at the same time, one of
// them fails, with that error or with the driver's. Replace fails with
// [ErrInvalidArgument] when old or replacement is empty or has more than
// 65536 bytes, when both are the same, and for an ID the table cannot hold.
//
// The store cannot tell whether both wrap the same real key. Pass only
// what the key management service returned for old. old stays in the
// table: when replacement turns out not to unwrap, the administrator adds
// old again as the newest one with plain SQL.
func (s *WrappedKeyStore) Replace(ctx context.Context, keyID string, old, replacement []byte) error {
	if err := checkWrappedKeyID(keyID); err != nil {
		return err
	}
	if err := checkWrappedKey(old); err != nil {
		return err
	}
	if err := checkWrappedKey(replacement); err != nil {
		return err
	}
	if string(old) == string(replacement) {
		return fmt.Errorf("%w: the replacement is the wrapped key it replaces", ErrInvalidArgument)
	}
	return s.insert(ctx, "replace a wrapped key", ErrWrappedKeyChanged, s.replace, keyID, old, replacement)
}

// permanentWrappedKeys is an expression that tells whether the table
// is a permanent one.
const permanentWrappedKeys = "(SELECT c.relpersistence OPERATOR(pg_catalog.=) 'p' FROM pg_catalog.pg_class AS c WHERE c.oid OPERATOR(pg_catalog.=) 'encryption_wrapped_keys'::pg_catalog.regclass::pg_catalog.oid)"

// insert runs one INSERT in a transaction of its own and reports success
// only after the commit: a wrapped key that was reported as stored is not
// left in a transaction that can still be rolled back. When the statement
// adds no row, nothing is committed and insert returns none. It fails with
// [ErrNotPermanent], and adds nothing, when the table is not a permanent
// one.
func (s *WrappedKeyStore) insert(ctx context.Context, what string, none error, query string, args ...any) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("reseal/postgres: %s: %w", what, err)
	}
	// After a commit this does nothing.
	defer func() { _ = tx.Rollback() }()
	var permanent sql.NullBool
	if err := tx.QueryRowContext(ctx, s.permanent).Scan(&permanent); err != nil {
		return fmt.Errorf("reseal/postgres: %s: %w", what, err)
	}
	if !permanent.Bool {
		return ErrNotPermanent
	}
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("reseal/postgres: %s: %w", what, err)
	}
	if n, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("reseal/postgres: %s: %w", what, err)
	} else if n != 1 {
		return none
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("reseal/postgres: %s: %w", what, err)
	}
	return nil
}

func checkWrappedKeyID(keyID string) error {
	if keyID == "" || !utf8.ValidString(keyID) || strings.ContainsRune(keyID, 0) {
		return fmt.Errorf("%w: a real key ID must be non-empty UTF-8 without NUL", ErrInvalidArgument)
	}
	return nil
}

func checkWrappedKey(wrapped []byte) error {
	if len(wrapped) == 0 || len(wrapped) > maxWrappedKeyBytes {
		return fmt.Errorf("%w: a wrapped key must have 1 to %d bytes", ErrInvalidArgument, maxWrappedKeyBytes)
	}
	return nil
}
