package sqlite

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/managed"
)

//go:embed keyset_schema.sql
var keySetSchema string

// KeySetSchema is the DDL of the tables the KeyStore reads, with the
// triggers that keep a key set's revision increasing and the real key and
// the scheme of a generation fixed: one statement per element, to be run in order, once,
// when the file is set up. The KeyStore never creates, alters or writes
// the tables.
var KeySetSchema = statements(keySetSchema)

func statements(file string) []string {
	parts := strings.Split(file, "\n-- statement\n")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

// loadKeySets reads the named key sets with their generations in one
// statement, and so in one snapshot; %s is the list of placeholders. A key
// set without generations yields one row with NULL in the generation's
// columns. The tables are named in main, so that temporary tables of the
// same names on the connection do not stand in for them.
const loadKeySets = `
SELECT s.key_name, s.revision, s.lease_seconds,
       v.version, v.key_id, v.can_encrypt, v.can_decrypt, v.expires_at, v.max_encryptions, v.scheme
FROM main.encryption_key_sets AS s
LEFT JOIN main.encryption_key_versions AS v ON v.key_name = s.key_name
WHERE s.key_name IN (%s)
ORDER BY s.key_name, v.version`

// ErrReadUncommitted reports a connection with PRAGMA read_uncommitted on.
// In shared-cache mode it reads changes that another connection of the
// process has not committed and may still roll back, so its answer confirms
// nothing.
var ErrReadUncommitted = errors.New("reseal/sqlite: the connection reads uncommitted data")

// committedConn takes one connection of the pool for the caller and checks
// that it reads committed data only; what names the caller's work in an
// error. It fails with [ErrReadUncommitted] when read_uncommitted is on.
//
// The setting belongs to a connection, so it is read on the connection the
// caller then uses. It is read with the PRAGMA statement: a table-valued
// function of the same name can be hidden by a temporary table.
func committedConn(ctx context.Context, db *sql.DB, what string) (*sql.Conn, error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("reseal/sqlite: %s: %w", what, err)
	}
	var readUncommitted sql.NullInt64
	err = conn.QueryRowContext(ctx, "PRAGMA read_uncommitted").Scan(&readUncommitted)
	switch {
	case errors.Is(err, sql.ErrNoRows), err == nil && (!readUncommitted.Valid || readUncommitted.Int64 != 0):
		err = ErrReadUncommitted
	case err != nil:
		err = fmt.Errorf("reseal/sqlite: %s: %w", what, err)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// KeyStore reads the state of key sets from a SQLite file. It implements
// managed.KeyMetadataStore and is safe for concurrent use.
type KeyStore struct {
	db *sql.DB
}

var _ managed.KeyMetadataStore = (*KeyStore)(nil)

// NewKeyStore returns a KeyStore that reads through db, a pool that is used
// for nothing else; see the package documentation.
func NewKeyStore(db *sql.DB) (*KeyStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: nil database", ErrInvalidArgument)
	}
	return &KeyStore{db: db}, nil
}

// Load returns the current state of the named key sets. Each call takes one
// connection of the pool, checks its read_uncommitted setting, and reads the
// key sets on that connection with one statement, a read of its own that
// ends before Load returns. A key
// set that has no row, or whose rows hold values outside the ranges of
// [KeySetSchema], is left out. Load fails with [ErrInvalidArgument] for a
// name that is empty, not valid UTF-8 or contains a NUL character, and with
// [ErrReadUncommitted] on a connection with read_uncommitted on; other
// errors wrap the driver's error.
func (s *KeyStore) Load(ctx context.Context, keyNames []string) ([]managed.KeySetState, error) {
	if len(keyNames) == 0 {
		return nil, nil
	}
	args := make([]any, len(keyNames))
	for i, name := range keyNames {
		if name == "" || !utf8.ValidString(name) || strings.ContainsRune(name, 0) {
			return nil, fmt.Errorf("%w: a key set name must be non-empty UTF-8 without NUL", ErrInvalidArgument)
		}
		args[i] = name
	}
	conn, err := committedConn(ctx, s.db, "load key sets")
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	query := fmt.Sprintf(loadKeySets, strings.TrimSuffix(strings.Repeat("?, ", len(args)), ", "))
	rows, err := conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("reseal/sqlite: load key sets: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var (
		states []managed.KeySetState
		bad    = map[string]bool{}
	)
	for rows.Next() {
		var r keySetRow
		if err := rows.Scan(&r.keyName, &r.revision, &r.lease,
			&r.version, &r.keyID, &r.canEncrypt, &r.canDecrypt, &r.expiresAt, &r.maxEncryptions, &r.scheme); err != nil {
			return nil, fmt.Errorf("reseal/sqlite: load key sets: %w", err)
		}
		name := r.keyName
		st, ok := r.state(name)
		if !ok {
			bad[name] = true
		}
		if n := len(states); n == 0 || states[n-1].KeyName != name {
			states = append(states, st)
		}
		if !r.version.Valid {
			continue // a key set without generations
		}
		meta, ok := r.metadata(name)
		if !ok {
			bad[name] = true
			continue
		}
		set := &states[len(states)-1]
		set.Versions = append(set.Versions, meta)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reseal/sqlite: load key sets: %w", err)
	}
	if len(bad) == 0 {
		return states, nil
	}
	kept := states[:0]
	for _, st := range states {
		if !bad[st.KeyName] {
			kept = append(kept, st)
		}
	}
	return kept, nil
}

// keySetRow is one row of loadKeySets.
type keySetRow struct {
	keyName        string
	revision       int64
	lease          sql.NullInt64
	version        sql.NullInt64
	keyID          sql.NullString
	canEncrypt     sql.NullInt64
	canDecrypt     sql.NullInt64
	expiresAt      sql.NullInt64 // microseconds since 1970 in UTC
	maxEncryptions sql.NullInt64
	scheme         sql.NullInt64
}

// maxLeaseSeconds is the longest lease that fits a time.Duration.
const maxLeaseSeconds = math.MaxInt64 / int64(time.Second)

func (r *keySetRow) state(name string) (managed.KeySetState, bool) {
	st := managed.KeySetState{KeyName: name}
	if r.revision < 1 || name == "" || !utf8.ValidString(name) {
		return st, false
	}
	st.Revision = uint64(r.revision)
	if r.lease.Valid {
		if r.lease.Int64 < 1 || r.lease.Int64 > maxLeaseSeconds {
			return st, false
		}
		st.Lease = time.Duration(r.lease.Int64) * time.Second
	}
	return st, true
}

func flag(v sql.NullInt64) (value, ok bool) {
	return v.Int64 == 1, v.Valid && (v.Int64 == 0 || v.Int64 == 1)
}

func (r *keySetRow) metadata(name string) (reseal.KeyMetadata, bool) {
	canEncrypt, okEncrypt := flag(r.canEncrypt)
	canDecrypt, okDecrypt := flag(r.canDecrypt)
	if r.version.Int64 < 1 || r.version.Int64 > math.MaxUint32 || r.keyID.String == "" || !okEncrypt || !okDecrypt {
		return reseal.KeyMetadata{}, false
	}
	meta := reseal.KeyMetadata{
		KeyName:    name,
		KeyID:      r.keyID.String,
		Version:    uint32(r.version.Int64),
		CanEncrypt: canEncrypt,
		CanDecrypt: canDecrypt,
	}
	if r.expiresAt.Valid {
		meta.ExpiresAt = time.UnixMicro(r.expiresAt.Int64).UTC()
	}
	if r.maxEncryptions.Valid {
		if r.maxEncryptions.Int64 < 1 || r.maxEncryptions.Int64 > maxLimit {
			return reseal.KeyMetadata{}, false
		}
		meta.MaxEncryptions = uint64(r.maxEncryptions.Int64)
	}
	switch r.scheme.Int64 {
	case int64(reseal.SchemeAES256GCM), int64(reseal.SchemeXAES256GCM):
		meta.Scheme = reseal.Scheme(r.scheme.Int64)
	default:
		return reseal.KeyMetadata{}, false
	}
	return meta, true
}
