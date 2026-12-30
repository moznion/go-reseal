package mysql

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
	ErrNoWrappedKey = errors.New("reseal/mysql: no wrapped key")
	// ErrWrappedKeyExists reports that a wrapped key is stored for the
	// real key ID already. Add never replaces it.
	ErrWrappedKeyExists = errors.New("reseal/mysql: the real key ID has a wrapped key")
	// ErrWrappedKeyChanged reports that the newest wrapped key is not the
	// one Replace was told to replace, or that none is stored.
	ErrWrappedKeyChanged = errors.New("reseal/mysql: the stored wrapped key is another one")
)

const (
	// maxWrappedKeyID is the size of the key_id column.
	maxWrappedKeyID = 255
	// maxWrappedKey is the size of a BLOB column.
	maxWrappedKey = 65535
)

// WrappedKeyStore keeps wrapped real keys in MySQL: for each real key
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
// Load, Add and Replace refuse a connection whose isolation level is READ
// UNCOMMITTED with [ErrReadUncommitted]: it reads rows that another session
// has not committed and may still roll back. Load also refuses a connection
// without autocommit with [ErrNoAutocommit]: its reads would stay in one
// transaction and stop seeing new wrapped keys. Add and Replace run in a
// transaction of their own and report success only after its commit, with
// or without autocommit. They are as durable as that commit: a server
// that acknowledges a commit before it is on disk can lose a wrapped key
// that was reported as stored.
type WrappedKeyStore struct {
	db                 *sql.DB
	opts               options
	load, add, replace string
}

// NewWrappedKeyStore returns a store that uses the table of
// [WrappedKeySchema] through db.
func NewWrappedKeyStore(db *sql.DB, opts ...Option) (*WrappedKeyStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: nil database", ErrInvalidArgument)
	}
	o, err := apply(opts)
	if err != nil {
		return nil, err
	}
	return &WrappedKeyStore{db: db, opts: o, load: o.in(loadWrappedKey), add: o.in(addWrappedKey), replace: o.in(replaceWrappedKey)}, nil
}

const (
	loadWrappedKey    = "SELECT wrapped_key FROM encryption_wrapped_keys WHERE key_id = ? ORDER BY wrapping DESC LIMIT 1"
	addWrappedKey     = "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) SELECT ?, 1, ? FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM encryption_wrapped_keys WHERE key_id = ?)"
	replaceWrappedKey = "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) SELECT l.key_id, l.wrapping + 1, ? FROM encryption_wrapped_keys AS l WHERE l.key_id = ? AND l.wrapped_key = ? AND NOT EXISTS (SELECT 1 FROM encryption_wrapped_keys AS n WHERE n.key_id = l.key_id AND n.wrapping > l.wrapping)"
)

// Load returns the newest wrapped key of a real key ID that is committed.
// It fails with [ErrNoWrappedKey] when none is stored, with
// [ErrReadUncommitted] or [ErrNoAutocommit] on a connection the store
// refuses, and with [ErrInvalidArgument] for an ID the table cannot hold;
// other errors wrap the driver's error.
func (s *WrappedKeyStore) Load(ctx context.Context, keyID string) ([]byte, error) {
	if err := checkWrappedKeyID(keyID); err != nil {
		return nil, err
	}
	conn, err := s.conn(ctx, "load a wrapped key", true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	var wrapped []byte
	err = conn.QueryRowContext(ctx, s.load, []byte(keyID)).Scan(&wrapped)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoWrappedKey
	}
	if err != nil {
		return nil, fmt.Errorf("reseal/mysql: load a wrapped key: %w", err)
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
	return s.insert(ctx, "add a wrapped key", ErrWrappedKeyExists, s.add, []byte(keyID), wrapped, []byte(keyID))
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
	return s.insert(ctx, "replace a wrapped key", ErrWrappedKeyChanged, s.replace, replacement, []byte(keyID), old)
}

// conn takes one connection of the pool for the caller and checks its
// settings on that connection; what names the caller's work in an error.
// It fails with [ErrUnusableTable] unless the table is a permanent InnoDB
// table, with [ErrReadUncommitted] unless the isolation level is one that
// reads committed data only, and, when autocommit is required, with
// [ErrNoAutocommit] without it.
func (s *WrappedKeyStore) conn(ctx context.Context, what string, autocommit bool) (*sql.Conn, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("reseal/mysql: %s: %w", what, err)
	}
	var (
		on        int64
		isolation []byte
	)
	err = conn.QueryRowContext(ctx, "SELECT @@session.autocommit, @@session.transaction_isolation").Scan(&on, &isolation)
	switch {
	case err != nil:
		err = fmt.Errorf("reseal/mysql: %s: %w", what, err)
	case !committedLevel(string(isolation)):
		err = ErrReadUncommitted
	case autocommit && on != 1:
		err = ErrNoAutocommit
	default:
		// A wrapped key in a temporary table is gone when the session
		// ends, and it is the only copy of its real key.
		err = s.opts.usable(ctx, conn, "encryption_wrapped_keys")
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// committedLevel reports whether an isolation level reads committed data
// only. A level this code does not know does not.
func committedLevel(level string) bool {
	switch level {
	case "READ-COMMITTED", "REPEATABLE-READ", "SERIALIZABLE":
		return true
	}
	return false
}

// insert runs one INSERT in a transaction of its own and reports success
// only after the commit: a wrapped key that was reported as stored is not
// left in a transaction that can still be rolled back. When the statement
// adds no row, nothing is committed and insert returns none.
func (s *WrappedKeyStore) insert(ctx context.Context, what string, none error, query string, args ...any) error {
	conn, err := s.conn(ctx, what, false)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("reseal/mysql: %s: %w", what, err)
	}
	// After a commit this does nothing.
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("reseal/mysql: %s: %w", what, err)
	}
	if n, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("reseal/mysql: %s: %w", what, err)
	} else if n != 1 {
		return none
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("reseal/mysql: %s: %w", what, err)
	}
	return nil
}

func checkWrappedKeyID(keyID string) error {
	if keyID == "" || !utf8.ValidString(keyID) || strings.ContainsRune(keyID, 0) || len(keyID) > maxWrappedKeyID {
		return fmt.Errorf("%w: a real key ID must be non-empty UTF-8 without NUL of at most 255 bytes", ErrInvalidArgument)
	}
	return nil
}

func checkWrappedKey(wrapped []byte) error {
	if len(wrapped) == 0 || len(wrapped) > maxWrappedKey {
		return fmt.Errorf("%w: a wrapped key must have 1 to 65535 bytes", ErrInvalidArgument)
	}
	return nil
}
