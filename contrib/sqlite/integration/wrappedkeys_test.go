package integration_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/moznion/go-reseal/contrib/sqlite"
)

func openWrappedKeys(t *testing.T) (*sql.DB, *sqlite.WrappedKeyStore) {
	t.Helper()
	db := open(t, filepath.Join(t.TempDir(), "wrapped_keys.db"), "rwc")
	for _, statement := range sqlite.WrappedKeySchema {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	s, err := sqlite.NewWrappedKeyStore(db)
	if err != nil {
		t.Fatal(err)
	}
	return db, s
}

func wrappedKeyIs(t *testing.T, s *sqlite.WrappedKeyStore, keyID string, want []byte) {
	t.Helper()
	got, err := s.Load(context.Background(), keyID)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%q: %x, %v; want %x", keyID, got, err, want)
	}
}

func noWrappedKey(t *testing.T, s *sqlite.WrappedKeyStore, keyID string) {
	t.Helper()
	if got, err := s.Load(context.Background(), keyID); !errors.Is(err, sqlite.ErrNoWrappedKey) || got != nil {
		t.Fatalf("%q: %x, %v", keyID, got, err)
	}
}

// A wrapped key is stored once per real key ID, byte for byte, and replaced
// only by whoever knows the one that is stored.
func TestWrappedKeyStore(t *testing.T) {
	ctx := context.Background()
	_, s := openWrappedKeys(t)
	every := make([]byte, 256)
	for i := range every {
		every[i] = byte(i)
	}
	noWrappedKey(t, s, "k1")
	if err := s.Add(ctx, "k1", every); err != nil {
		t.Fatal(err)
	}
	wrappedKeyIs(t, s, "k1", every)

	// Add never replaces, not even by the same bytes.
	for name, wrapped := range map[string][]byte{"other bytes": {9, 9}, "same bytes": every} {
		if err := s.Add(ctx, "k1", wrapped); !errors.Is(err, sqlite.ErrWrappedKeyExists) {
			t.Fatalf("Add again, %s: %v", name, err)
		}
		wrappedKeyIs(t, s, "k1", every)
	}

	// Real key IDs are compared byte for byte.
	others := map[string][]byte{"K1": {1}, "k1 ": {2}, "k10": {3}, "\u9375": {4}, "k\u00e9": {5}, "ke\u0301": {6}}
	for id, wrapped := range others {
		if err := s.Add(ctx, id, wrapped); err != nil {
			t.Fatalf("%q: %v", id, err)
		}
	}
	for id, wrapped := range others {
		wrappedKeyIs(t, s, id, wrapped)
	}
	wrappedKeyIs(t, s, "k1", every)
	noWrappedKey(t, s, "k")

	// Replace needs the stored wrapped key.
	if err := s.Replace(ctx, "k1", []byte{9, 9}, []byte{7}); !errors.Is(err, sqlite.ErrWrappedKeyChanged) {
		t.Fatalf("Replace with another old one: %v", err)
	}
	wrappedKeyIs(t, s, "k1", every)
	if err := s.Replace(ctx, "K1", every, []byte{7}); !errors.Is(err, sqlite.ErrWrappedKeyChanged) {
		t.Fatalf("Replace with the wrapped key of another real key ID: %v", err)
	}
	wrappedKeyIs(t, s, "K1", []byte{1})
	if err := s.Replace(ctx, "unknown", every, []byte{7}); !errors.Is(err, sqlite.ErrWrappedKeyChanged) {
		t.Fatalf("Replace for an unknown real key ID: %v", err)
	}
	noWrappedKey(t, s, "unknown")
	if err := s.Replace(ctx, "k1", every, []byte{7, 0, 7}); err != nil {
		t.Fatal(err)
	}
	wrappedKeyIs(t, s, "k1", []byte{7, 0, 7})
	if err := s.Replace(ctx, "k1", every, []byte{8}); !errors.Is(err, sqlite.ErrWrappedKeyChanged) {
		t.Fatalf("Replace a second time: %v", err)
	}
	wrappedKeyIs(t, s, "k1", []byte{7, 0, 7})
	wrappedKeyIs(t, s, "K1", []byte{1})
}

// The table refuses what would lose a real key.
func TestWrappedKeySchemaRefuses(t *testing.T) {
	ctx := context.Background()
	db, s := openWrappedKeys(t)
	if err := s.Add(ctx, "k1", []byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	for why, statement := range map[string]string{
		"delete":                         "DELETE FROM encryption_wrapped_keys",
		"delete one":                     "DELETE FROM encryption_wrapped_keys WHERE key_id = 'k1'",
		"another real key ID":            "UPDATE encryption_wrapped_keys SET key_id = 'other' WHERE key_id = 'k1'",
		"another wrapping":               "UPDATE encryption_wrapped_keys SET wrapping = 2 WHERE key_id = 'k1'",
		"every wrapped key overwritten":  "UPDATE encryption_wrapped_keys SET wrapped_key = x'01'",
		"emptied wrapped key":            "UPDATE encryption_wrapped_keys SET wrapped_key = x'' WHERE key_id = 'k1'",
		"empty real key ID":              "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('', 1, x'01')",
		"empty wrapped key":              "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k9', 1, x'')",
		"no wrapped key":                 "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k9', 1, NULL)",
		"the same wrapping again":        "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', 1, x'01')",
		"a wrapping left out":            "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', 3, x'01')",
		"a first wrapping that is not 1": "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k9', 2, x'01')",
		"wrapping 0":                     "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k9', 0, x'01')",
		"insert or replace":              "INSERT OR REPLACE INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', 1, x'01')",
		"upsert":                         "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', 1, x'01') ON CONFLICT (key_id, wrapping) DO UPDATE SET wrapped_key = excluded.wrapped_key",
	} {
		if _, err := db.Exec(statement); err == nil {
			t.Errorf("%s: the database accepted %s", why, statement)
		}
	}
	wrappedKeyIs(t, s, "k1", []byte{1, 2, 3})
	noWrappedKey(t, s, "k9")
	noWrappedKey(t, s, "other")
}

// Of several administrators that add a wrapped key for one real key ID at
// the same time, one succeeds, and its wrapped key is the stored one.
func TestWrappedKeyConcurrentAdd(t *testing.T) {
	ctx := context.Background()
	_, s := openWrappedKeys(t)
	const writers = 8
	errs := make([]error, writers)
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = s.Add(ctx, "k1", []byte{byte(i + 1)})
		}()
	}
	wg.Wait()
	winner := -1
	for i, err := range errs {
		if err != nil {
			continue
		}
		if winner >= 0 {
			t.Fatalf("writers %d and %d both added a wrapped key", winner, i)
		}
		winner = i
	}
	if winner < 0 {
		t.Fatalf("no writer added a wrapped key: %v", errs)
	}
	wrappedKeyIs(t, s, "k1", []byte{byte(winner + 1)})
}

// Wrapping a key again adds a row and keeps every earlier wrapped key, so
// that a replacement that turns out to be wrong loses nothing.
func TestWrappedKeyHistoryIsKept(t *testing.T) {
	ctx := context.Background()
	db, s := openWrappedKeys(t)
	first, second, third := []byte{1, 2, 3}, []byte{4}, []byte{5, 5}
	if err := s.Add(ctx, "k1", first); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(ctx, "k2", []byte{9}); err != nil {
		t.Fatal(err)
	}
	if err := s.Replace(ctx, "k1", first, second); err != nil {
		t.Fatal(err)
	}
	if err := s.Replace(ctx, "k1", second, third); err != nil {
		t.Fatal(err)
	}
	// Only the newest one can be replaced.
	for name, old := range map[string][]byte{"the first": first, "the second": second} {
		if err := s.Replace(ctx, "k1", old, []byte{6}); !errors.Is(err, sqlite.ErrWrappedKeyChanged) {
			t.Fatalf("Replace of %s: %v", name, err)
		}
	}
	wrappedKeyIs(t, s, "k1", third)
	wrappedKeyIs(t, s, "k2", []byte{9})
	history := func() [][]byte {
		t.Helper()
		rows, err := db.Query("SELECT wrapped_key FROM encryption_wrapped_keys WHERE key_id = 'k1' ORDER BY wrapping")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var all [][]byte
		for rows.Next() {
			var w []byte
			if err := rows.Scan(&w); err != nil {
				t.Fatal(err)
			}
			all = append(all, bytes.Clone(w))
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return all
	}
	if got := history(); len(got) != 3 || !bytes.Equal(got[0], first) || !bytes.Equal(got[1], second) || !bytes.Equal(got[2], third) {
		t.Fatalf("history %x", got)
	}
	// The administrator goes back to an earlier wrapped key by adding it
	// as the next wrapping.
	if _, err := db.Exec("INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', 4, x'010203')"); err != nil {
		t.Fatal(err)
	}
	wrappedKeyIs(t, s, "k1", first)
	if got := history(); len(got) != 4 {
		t.Fatalf("history %x", got)
	}
}

// In shared-cache mode a connection with read_uncommitted on reads a
// wrapped key that another connection has not committed. A provider that
// cached its real key would write values that nothing can read once the
// insert is rolled back. The store refuses such a connection.
func TestWrappedKeyStoreRefusesReadUncommitted(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "wrapped_keys.db")
	shared := func(pragmas ...string) *sql.DB {
		t.Helper()
		dsn := "file:" + path + "?cache=shared&_pragma=busy_timeout(5000)"
		for _, p := range pragmas {
			dsn += "&_pragma=" + p
		}
		db, err := sql.Open("sqlite", dsn)
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(1)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	store := func(db *sql.DB) *sqlite.WrappedKeyStore {
		t.Helper()
		s, err := sqlite.NewWrappedKeyStore(db)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	admin := shared()
	for _, statement := range sqlite.WrappedKeySchema {
		exec(t, admin, statement)
	}
	if err := store(admin).Add(ctx, "k0", []byte("committed")); err != nil {
		t.Fatal(err)
	}
	dirty, clean := shared("read_uncommitted(1)"), shared()

	tx, err := admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec("INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', 1, x'0102')"); err != nil {
		t.Fatal(err)
	}
	// The connection does see the row that is not committed.
	var seen []byte
	if err := dirty.QueryRow("SELECT wrapped_key FROM encryption_wrapped_keys WHERE key_id = 'k1'").Scan(&seen); err != nil || !bytes.Equal(seen, []byte{1, 2}) {
		t.Fatalf("the connection read %x, %v", seen, err)
	}
	for _, keyID := range []string{"k1", "k0"} {
		if got, err := store(dirty).Load(ctx, keyID); !errors.Is(err, sqlite.ErrReadUncommitted) || got != nil {
			t.Fatalf("Load of %s with read_uncommitted: %x, %v", keyID, got, err)
		}
	}
	if err := store(dirty).Add(ctx, "k2", []byte{3}); !errors.Is(err, sqlite.ErrReadUncommitted) {
		t.Fatalf("Add with read_uncommitted: %v", err)
	}
	if err := store(dirty).Replace(ctx, "k0", []byte("committed"), []byte{4}); !errors.Is(err, sqlite.ErrReadUncommitted) {
		t.Fatalf("Replace with read_uncommitted: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	noWrappedKey(t, store(clean), "k1")
	noWrappedKey(t, store(clean), "k2")
	wrappedKeyIs(t, store(clean), "k0", []byte("committed"))
	// The setting is the connection's: turned off, the connection is
	// accepted. A temporary table does not answer for it.
	exec(t, dirty, "CREATE TEMP TABLE pragma_read_uncommitted (read_uncommitted INTEGER)")
	exec(t, dirty, "INSERT INTO temp.pragma_read_uncommitted VALUES (0)")
	if got, err := store(dirty).Load(ctx, "k0"); !errors.Is(err, sqlite.ErrReadUncommitted) || got != nil {
		t.Fatalf("Load behind a temporary table: %x, %v", got, err)
	}
	exec(t, dirty, "PRAGMA read_uncommitted = 0")
	wrappedKeyIs(t, store(dirty), "k0", []byte("committed"))
}

// A success of Add or Replace means that the wrapped key is committed:
// another connection reads it after the writer's connection is closed. On
// a connection that is inside a transaction of somebody else, they fail
// and leave nothing in it.
func TestWrappedKeyWritesAreCommitted(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "wrapped_keys.db")
	writer := open(t, path, "rwc")
	writer.SetMaxOpenConns(1)
	for _, statement := range sqlite.WrappedKeySchema {
		exec(t, writer, statement)
	}
	s, err := sqlite.NewWrappedKeyStore(writer)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Add(ctx, "k1", []byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := s.Replace(ctx, "k1", []byte{1}, []byte{2}); err != nil {
		t.Fatal(err)
	}
	// A refusal commits nothing and leaves no transaction open.
	if err := s.Add(ctx, "k1", []byte{9}); !errors.Is(err, sqlite.ErrWrappedKeyExists) {
		t.Fatal(err)
	}
	if err := s.Replace(ctx, "k1", []byte{1}, []byte{9}); !errors.Is(err, sqlite.ErrWrappedKeyChanged) {
		t.Fatal(err)
	}
	// Somebody began a transaction on the pool's connection.
	exec(t, writer, "BEGIN")
	if err := s.Add(ctx, "k2", []byte{3}); err == nil {
		t.Fatal("Add reported success inside a transaction it cannot commit")
	}
	if err := s.Replace(ctx, "k1", []byte{2}, []byte{4}); err == nil {
		t.Fatal("Replace reported success inside a transaction it cannot commit")
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := sqlite.NewWrappedKeyStore(open(t, path, "ro"))
	if err != nil {
		t.Fatal(err)
	}
	wrappedKeyIs(t, reader, "k1", []byte{2})
	noWrappedKey(t, reader, "k2")
}
