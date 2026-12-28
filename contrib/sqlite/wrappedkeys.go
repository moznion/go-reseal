package sqlite

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

//go:embed wrapped_keys_schema.sql
var wrappedKeySchema string

// WrappedKeySchema is the DDL of the table a WrappedKeyStore uses, with the
// triggers that keep its rows from being changed or deleted: one statement per element, to be run in order, once. A
// program that keeps its wrapped keys elsewhere does not need it.
var WrappedKeySchema = statements(wrappedKeySchema)

// Errors of a WrappedKeyStore, for use with [errors.Is].
var (
	// ErrNoWrappedKey reports that no wrapped key is stored for the real
	// key ID.
	ErrNoWrappedKey = errors.New("reseal/sqlite: no wrapped key")
	// ErrWrappedKeyExists reports that a wrapped key is stored for the
	// real key ID already. Add never replaces it.
	ErrWrappedKeyExists = errors.New("reseal/sqlite: the real key ID has a wrapped key")
	// ErrWrappedKeyChanged reports that the newest wrapped key is not the
	// one Replace was told to replace, or that none is stored.
	ErrWrappedKeyChanged = errors.New("reseal/sqlite: the stored wrapped key is another one")
)

// WrappedKeyStore keeps wrapped real keys in SQLite: for each real key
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
// Load, Add and Replace refuse a connection with PRAGMA read_uncommitted
// on with [ErrReadUncommitted]: in shared-cache mode it reads rows that
// another connection of the process has not committed and may still roll
// back. Add and Replace run in a transaction of their own and report
// success only after its commit. They are as durable as that commit: a
// file that is written with PRAGMA synchronous below FULL can lose a
// wrapped key that was reported as stored.
type WrappedKeyStore struct {
	db *sql.DB
}

// NewWrappedKeyStore returns a store that uses the table of
// [WrappedKeySchema] through db.
func NewWrappedKeyStore(db *sql.DB) (*WrappedKeyStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: nil database", ErrInvalidArgument)
	}
	return &WrappedKeyStore{db: db}, nil
}

// Load returns the newest wrapped key of a real key ID that is committed.
// It fails with [ErrNoWrappedKey] when none is stored, with
// [ErrReadUncommitted] on a connection with read_uncommitted on, and with
// [ErrInvalidArgument] for an ID the table cannot hold; other errors wrap
// the driver's error.
func (s *WrappedKeyStore) Load(ctx context.Context, keyID string) ([]byte, error) {
	if err := checkWrappedKeyID(keyID); err != nil {
		return nil, err
	}
	conn, err := committedConn(ctx, s.db, "load a wrapped key")
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	var wrapped []byte
	err = conn.QueryRowContext(ctx, "SELECT wrapped_key FROM main.encryption_wrapped_keys WHERE key_id = ? ORDER BY wrapping DESC LIMIT 1", keyID).Scan(&wrapped)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoWrappedKey
	}
	if err != nil {
		return nil, fmt.Errorf("reseal/sqlite: load a wrapped key: %w", err)
	}
	return wrapped, nil
}

// Add stores the wrapped key of a real key ID that has none. It fails with
// [ErrWrappedKeyExists] when one is stored, whatever its bytes, and leaves
// that one as it is.
func (s *WrappedKeyStore) Add(ctx context.Context, keyID string, wrapped []byte) error {
	if err := checkWrappedKeyID(keyID); err != nil {
		return err
	}
	if err := checkWrappedKey(wrapped); err != nil {
		return err
	}
	return s.insert(ctx, "add a wrapped key", ErrWrappedKeyExists, "INSERT INTO main.encryption_wrapped_keys (key_id, wrapping, wrapped_key) SELECT ?, 1, ? WHERE NOT EXISTS (SELECT 1 FROM main.encryption_wrapped_keys WHERE key_id = ?)", keyID, wrapped, keyID)
}

// Replace adds replacement as the newest wrapped key of the real key ID:
// the same real key, wrapped again. old is the wrapped key Load returns
// now; Replace fails with [ErrWrappedKeyChanged] when it is not, and adds
// nothing then. When two administrators replace at the same time, one of
// them fails, with that error or with the driver's.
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
	return s.insert(ctx, "replace a wrapped key", ErrWrappedKeyChanged, "INSERT INTO main.encryption_wrapped_keys (key_id, wrapping, wrapped_key) SELECT l.key_id, l.wrapping + 1, ? FROM main.encryption_wrapped_keys AS l WHERE l.key_id = ? AND l.wrapped_key = ? AND NOT EXISTS (SELECT 1 FROM main.encryption_wrapped_keys AS n WHERE n.key_id = l.key_id AND n.wrapping > l.wrapping)", replacement, keyID, old)
}

// insert runs one INSERT in a transaction of its own and reports success
// only after the commit: a wrapped key that was reported as stored is not
// left in a transaction that can still be rolled back. When the statement
// adds no row, nothing is committed and insert returns none.
func (s *WrappedKeyStore) insert(ctx context.Context, what string, none error, query string, args ...any) error {
	conn, err := committedConn(ctx, s.db, what)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("reseal/sqlite: %s: %w", what, err)
	}
	// After a commit this does nothing.
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("reseal/sqlite: %s: %w", what, err)
	}
	if n, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("reseal/sqlite: %s: %w", what, err)
	} else if n != 1 {
		return none
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("reseal/sqlite: %s: %w", what, err)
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
	if len(wrapped) == 0 {
		return fmt.Errorf("%w: a wrapped key must have 1 byte or more", ErrInvalidArgument)
	}
	return nil
}
