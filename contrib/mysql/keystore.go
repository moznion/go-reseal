package mysql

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
// when the database is set up. The KeyStore never creates, alters or writes
// the tables.
var KeySetSchema = statements(keySetSchema)

func statements(file string) []string {
	parts := strings.Split(file, "\n-- statement\n")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

var (
	// ErrNotPrimary reports that the server that answered is read-only, as
	// a replica is. Its answer can be behind the source, so it confirms
	// nothing.
	ErrNotPrimary = errors.New("reseal/mysql: the server is read-only")
	// ErrNoAutocommit reports a connection that does not commit each
	// statement on its own. Its next read could come from the snapshot of
	// an earlier one, so its answer confirms nothing.
	ErrNoAutocommit = errors.New("reseal/mysql: the connection does not autocommit")
	// ErrReadUncommitted reports a connection whose isolation level is
	// READ UNCOMMITTED. It can read a change the administrator has not
	// committed and may still roll back, so its answer confirms nothing.
	ErrReadUncommitted = errors.New("reseal/mysql: the connection reads uncommitted data")
)

// loadKeySets reads the named key sets with their generations in one
// statement, and so in one snapshot; %s is the list of placeholders. A key
// set without generations yields one row with NULL in the generation's
// columns. The deadline is read as microseconds since 1970 in UTC, so that
// neither the session's time zone nor the driver's settings change it. The
// first three columns describe the server and the connection that answer.
const loadKeySets = `
SELECT (@@global.read_only OR @@global.super_read_only OR @@global.innodb_read_only), @@session.autocommit,
       @@session.transaction_isolation,
       s.key_name, s.revision, s.lease_seconds,
       v.version, v.key_id, v.can_encrypt, v.can_decrypt,
       TIMESTAMPDIFF(MICROSECOND, '1970-01-01 00:00:00', v.expires_at), v.max_encryptions, v.scheme
FROM encryption_key_sets AS s
LEFT JOIN encryption_key_versions AS v ON v.key_name = s.key_name
WHERE s.key_name IN (%s)
ORDER BY s.key_name, v.version`

// KeyStore reads the state of key sets from MySQL. It implements
// managed.KeyMetadataStore and is safe for concurrent use.
type KeyStore struct {
	db   *sql.DB
	opts options
	load string
}

var _ managed.KeyMetadataStore = (*KeyStore)(nil)

// NewKeyStore returns a KeyStore that reads through db. db must be a pool
// that is used for nothing else and connect to the source server with
// autocommit on and an isolation level of READ COMMITTED or above, and
// every connection must use the
// default database that holds the tables the administrator maintains,
// unless [InDatabase] names it; see the package documentation.
func NewKeyStore(db *sql.DB, opts ...Option) (*KeyStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: nil database", ErrInvalidArgument)
	}
	o, err := apply(opts)
	if err != nil {
		return nil, err
	}
	return &KeyStore{db: db, opts: o, load: o.in(loadKeySets)}, nil
}

// Load returns the current state of the named key sets, read with one
// statement in a read-only READ COMMITTED transaction of its own: whatever
// was left on the connection, the statement reads a new snapshot of
// committed data. A key set that has no row, or whose
// rows hold values outside the ranges of [KeySetSchema], is left out. Load
// fails with [ErrNotPrimary] when the server is read-only, with
// [ErrNoAutocommit] when the connection does not autocommit, with
// [ErrReadUncommitted] when its isolation level is READ UNCOMMITTED, with
// [ErrUnusableTable] when a table name resolves to a temporary table, a
// view or a table that is not InnoDB, and with [ErrInvalidArgument] for a
// name the table cannot store; other errors wrap the driver's error.
func (s *KeyStore) Load(ctx context.Context, keyNames []string) ([]managed.KeySetState, error) {
	if len(keyNames) == 0 {
		return nil, nil
	}
	args := make([]any, len(keyNames))
	for i, name := range keyNames {
		if name == "" || len(name) > maxKeyID || !utf8.ValidString(name) {
			return nil, fmt.Errorf("%w: a key set name must be UTF-8 of 1 to %d bytes", ErrInvalidArgument, maxKeyID)
		}
		// Bytes, not text: the column is binary.
		args[i] = []byte(name)
	}
	query := fmt.Sprintf(s.load, strings.TrimSuffix(strings.Repeat("?, ", len(args)), ", "))
	// The level is set for this transaction, and the server refuses to
	// set it while the connection has a transaction open.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("reseal/mysql: load key sets: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// A temporary table of this session would be read instead of what the
	// administrator maintains.
	for _, table := range []string{"encryption_key_sets", "encryption_key_versions"} {
		if err := s.opts.usable(ctx, tx, table); err != nil {
			return nil, err
		}
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("reseal/mysql: load key sets: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var (
		states []managed.KeySetState
		bad    = map[string]bool{}
	)
	for rows.Next() {
		var r keySetRow
		if err := rows.Scan(&r.readOnly, &r.autocommit, &r.isolation, &r.keyName, &r.revision, &r.lease,
			&r.version, &r.keyID, &r.canEncrypt, &r.canDecrypt, &r.expiresAt, &r.maxEncryptions, &r.scheme); err != nil {
			return nil, fmt.Errorf("reseal/mysql: load key sets: %w", err)
		}
		if r.readOnly != 0 {
			return nil, ErrNotPrimary
		}
		if r.autocommit != 1 {
			return nil, ErrNoAutocommit
		}
		// Only the levels that read committed data. A level this code
		// does not know is refused as well.
		if !committedLevel(string(r.isolation)) {
			return nil, ErrReadUncommitted
		}
		name := string(r.keyName)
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
		return nil, fmt.Errorf("reseal/mysql: load key sets: %w", err)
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
	readOnly       int64
	autocommit     int64
	isolation      []byte
	keyName        []byte
	revision       int64
	lease          sql.NullInt64
	version        sql.NullInt64
	keyID          []byte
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
	if r.version.Int64 < 1 || r.version.Int64 > math.MaxUint32 || len(r.keyID) == 0 || !okEncrypt || !okDecrypt {
		return reseal.KeyMetadata{}, false
	}
	meta := reseal.KeyMetadata{
		KeyName:    name,
		KeyID:      string(r.keyID),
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
