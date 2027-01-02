package postgres

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/managed"
)

// KeySetSchema is the DDL of the tables the KeyStore reads, with the
// triggers that keep a key set's revision increasing and the real key
// of a generation fixed. Run it once when the database is set up; the KeyStore
// never creates, alters or writes the tables.
//
//go:embed keyset_schema.sql
var KeySetSchema string

// ErrNotPrimary reports that the database answered while in recovery, as a
// standby does. Its answer can be behind the primary, so it confirms
// nothing.
var ErrNotPrimary = errors.New("reseal/postgres: the database is in recovery")

// loadKeySets reads the named key sets ($1, a JSON array of names) with
// their generations in one statement, and so in one snapshot. Every row says
// whether the server is in recovery, and there is at least one: when no key
// set is found, a single row with NULL in all other columns. A key set
// without generations yields one row with NULL in the generation's columns.
// No key set is found unless both names resolve to permanent tables: a
// temporary table comes before every schema of the search_path.
//
// Like every statement of this package it names the schema of the functions,
// the operators and the types it uses. Otherwise one that somebody created
// in a schema of the search_path could run in their place: PostgreSQL
// prefers the better match of the argument types to the order of the
// schemas.
const loadKeySets = `
SELECT r.recovery, s.key_name, s.revision, s.lease_seconds,
       v.version, v.key_id, v.status, v.expires_at
FROM (SELECT pg_catalog.pg_is_in_recovery() AS recovery) AS r
LEFT JOIN encryption_key_sets AS s
   ON s.key_name OPERATOR(pg_catalog.=) ANY (SELECT pg_catalog.jsonb_array_elements_text($1::pg_catalog.jsonb))
  AND (SELECT pg_catalog.bool_and(c.relpersistence OPERATOR(pg_catalog.=) 'p') FROM pg_catalog.pg_class AS c
       WHERE c.oid OPERATOR(pg_catalog.=) ANY (ARRAY['encryption_key_sets'::pg_catalog.regclass, 'encryption_key_versions'::pg_catalog.regclass]::pg_catalog.oid[]))
LEFT JOIN encryption_key_versions AS v ON v.key_name OPERATOR(pg_catalog.=) s.key_name
ORDER BY s.key_name, v.version`

// KeyStore reads the state of key sets from PostgreSQL. It implements
// managed.KeyMetadataStore and is safe for concurrent use.
type KeyStore struct {
	db   *sql.DB
	load string
}

var _ managed.KeyMetadataStore = (*KeyStore)(nil)

// NewKeyStore returns a KeyStore that reads through db. db must connect to
// the primary, and every connection must resolve the tables of
// [KeySetSchema] to the ones the administrator maintains: name their schema
// with [InSchema], or see the package documentation.
func NewKeyStore(db *sql.DB, opts ...Option) (*KeyStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: nil database", ErrInvalidArgument)
	}
	o, err := apply(opts)
	if err != nil {
		return nil, err
	}
	return &KeyStore{db: db, load: o.in(loadKeySets)}, nil
}

// Load returns the current state of the named key sets, read with one
// statement outside any transaction of the caller. A key set that has no
// row, or whose rows hold values outside the ranges of [KeySetSchema], is
// left out, and so is every key set when the connection resolves a table
// to a temporary or unlogged one. Load fails with [ErrNotPrimary] when the database is in
// recovery and with [ErrInvalidArgument] for a name PostgreSQL cannot
// store; other errors wrap the driver's error.
func (s *KeyStore) Load(ctx context.Context, keyNames []string) ([]managed.KeySetState, error) {
	if len(keyNames) == 0 {
		return nil, nil
	}
	if err := checkKeyNames(keyNames); err != nil {
		return nil, err
	}
	names, err := json.Marshal(keyNames)
	if err != nil {
		return nil, fmt.Errorf("%w: key set names", ErrInvalidArgument)
	}
	rows, err := s.db.QueryContext(ctx, s.load, string(names))
	if err != nil {
		return nil, fmt.Errorf("reseal/postgres: load key sets: %w", err)
	}
	defer func() { _ = rows.Close() }()

	states, bad, err := readKeySets(rows)
	if err != nil {
		return nil, err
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

// checkKeyNames refuses the names that PostgreSQL cannot store.
func checkKeyNames(keyNames []string) error {
	for _, name := range keyNames {
		if name == "" || !utf8.ValidString(name) || strings.ContainsRune(name, 0) {
			return fmt.Errorf("%w: a key set name must be non-empty UTF-8 without NUL", ErrInvalidArgument)
		}
	}
	return nil
}

// readKeySets reads the rows of loadKeySets, in which the rows of a key set
// follow each other. bad names the key sets that have a row with a value
// outside its range: their states are incomplete and must not be used.
func readKeySets(rows *sql.Rows) (states []managed.KeySetState, bad map[string]bool, err error) {
	bad = map[string]bool{}
	for rows.Next() {
		var r keySetRow
		if err := rows.Scan(&r.recovery, &r.keyName, &r.revision, &r.lease,
			&r.version, &r.keyID, &r.status, &r.expiresAt); err != nil {
			return nil, nil, fmt.Errorf("reseal/postgres: load key sets: %w", err)
		}
		if r.recovery {
			return nil, nil, ErrNotPrimary
		}
		if !r.keyName.Valid {
			continue // none of the named key sets was found
		}
		st, ok := r.state()
		if !ok {
			bad[r.keyName.String] = true
		}
		if n := len(states); n == 0 || states[n-1].KeyName != r.keyName.String {
			states = append(states, st)
		}
		if !r.version.Valid {
			continue // a key set without generations
		}
		meta, ok := r.metadata()
		if !ok {
			bad[r.keyName.String] = true
			continue
		}
		set := &states[len(states)-1]
		set.Versions = append(set.Versions, meta)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("reseal/postgres: load key sets: %w", err)
	}
	return states, bad, nil
}

// keySetRow is one row of loadKeySets.
type keySetRow struct {
	recovery  bool
	keyName   sql.NullString
	revision  sql.NullInt64
	lease     sql.NullInt64
	version   sql.NullInt64
	keyID     sql.NullString
	status    sql.NullString
	expiresAt sql.NullTime
}

// keyStatuses holds the values of the column status.
var keyStatuses = map[string]reseal.KeyStatus{
	"current":      reseal.KeyCurrent,
	"decrypt_only": reseal.KeyDecryptOnly,
	"disabled":     reseal.KeyDisabled,
}

// maxLeaseSeconds is the longest lease that fits a time.Duration.
const maxLeaseSeconds = math.MaxInt64 / int64(time.Second)

func (r *keySetRow) state() (managed.KeySetState, bool) {
	st := managed.KeySetState{KeyName: r.keyName.String}
	if r.revision.Int64 < 1 { // also when it is NULL
		return st, false
	}
	st.Revision = uint64(r.revision.Int64)
	if r.lease.Valid {
		if r.lease.Int64 < 1 || r.lease.Int64 > maxLeaseSeconds {
			return st, false
		}
		st.Lease = time.Duration(r.lease.Int64) * time.Second
	}
	return st, true
}

func (r *keySetRow) metadata() (reseal.KeyMetadata, bool) {
	// The zero value of a missing status is no key of the map either.
	status, known := keyStatuses[r.status.String]
	if r.version.Int64 < 1 || r.version.Int64 > math.MaxUint32 || !r.keyID.Valid || !known {
		return reseal.KeyMetadata{}, false
	}
	meta := reseal.KeyMetadata{
		KeyName: r.keyName.String,
		KeyID:   r.keyID.String,
		Version: uint32(r.version.Int64),
		Status:  status,
	}
	if r.expiresAt.Valid {
		meta.ExpiresAt = r.expiresAt.Time
	}
	return meta, true
}
