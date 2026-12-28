package mysql_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/moznion/go-reseal/contrib/mysql"
)

// The signature a provider of real keys reads wrapped keys with.
var _ func(context.Context, string) ([]byte, error) = (*mysql.WrappedKeyStore)(nil).Load

func TestWrappedKeyStoreArguments(t *testing.T) {
	ctx := context.Background()
	if s, err := mysql.NewWrappedKeyStore(nil); !errors.Is(err, mysql.ErrInvalidArgument) || s != nil {
		t.Fatalf("nil database: %v", err)
	}
	fake := &fakeDB{}
	s, err := mysql.NewWrappedKeyStore(sql.OpenDB(fake))
	if err != nil {
		t.Fatal(err)
	}
	w := []byte{1}
	for name, id := range map[string]string{"empty": "", "invalid UTF-8": "k\xff", "NUL": "k\x00k", "too long": strings.Repeat("k", 256)} {
		if got, err := s.Load(ctx, id); !errors.Is(err, mysql.ErrInvalidArgument) || got != nil {
			t.Errorf("Load, %s: %v", name, err)
		}
		if err := s.Add(ctx, id, w); !errors.Is(err, mysql.ErrInvalidArgument) {
			t.Errorf("Add, %s: %v", name, err)
		}
		if err := s.Replace(ctx, id, w, []byte{2}); !errors.Is(err, mysql.ErrInvalidArgument) {
			t.Errorf("Replace, %s: %v", name, err)
		}
	}
	for name, wrapped := range map[string][]byte{"nil": nil, "empty": {}, "too long": make([]byte, 65536)} {
		if err := s.Add(ctx, "k1", wrapped); !errors.Is(err, mysql.ErrInvalidArgument) {
			t.Errorf("Add, %s: %v", name, err)
		}
		if err := s.Replace(ctx, "k1", wrapped, w); !errors.Is(err, mysql.ErrInvalidArgument) {
			t.Errorf("Replace, old %s: %v", name, err)
		}
		if err := s.Replace(ctx, "k1", w, wrapped); !errors.Is(err, mysql.ErrInvalidArgument) {
			t.Errorf("Replace, new %s: %v", name, err)
		}
	}
	if err := s.Replace(ctx, "k1", []byte{1, 2}, []byte{1, 2}); !errors.Is(err, mysql.ErrInvalidArgument) {
		t.Errorf("Replace by itself: %v", err)
	}
	if n := fake.queries.Load(); n != 0 {
		t.Fatalf("%d statements for arguments that need none", n)
	}

	// The driver's error is wrapped, and is none of the store's answers.
	broken := errors.New("connection lost")
	s, err = mysql.NewWrappedKeyStore(sql.OpenDB(&fakeDB{err: broken}))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Load(ctx, "k1"); !errors.Is(err, broken) || errors.Is(err, mysql.ErrNoWrappedKey) || got != nil {
		t.Errorf("Load: %v", err)
	}
	if err := s.Add(ctx, "k1", w); err == nil || errors.Is(err, mysql.ErrWrappedKeyExists) || errors.Is(err, mysql.ErrInvalidArgument) {
		t.Errorf("Add: %v", err)
	}
	if err := s.Replace(ctx, "k1", w, []byte{2}); err == nil || errors.Is(err, mysql.ErrWrappedKeyChanged) || errors.Is(err, mysql.ErrInvalidArgument) {
		t.Errorf("Replace: %v", err)
	}
}

func openWrappedKeys(t *testing.T) (*sql.DB, *mysql.WrappedKeyStore) {
	t.Helper()
	db := openDB(t)
	for _, statement := range mysql.WrappedKeySchema {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	s, err := mysql.NewWrappedKeyStore(db)
	if err != nil {
		t.Fatal(err)
	}
	return db, s
}

func wrappedKeyIs(t *testing.T, s *mysql.WrappedKeyStore, keyID string, want []byte) {
	t.Helper()
	got, err := s.Load(context.Background(), keyID)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%q: %x, %v; want %x", keyID, got, err, want)
	}
}

func noWrappedKey(t *testing.T, s *mysql.WrappedKeyStore, keyID string) {
	t.Helper()
	if got, err := s.Load(context.Background(), keyID); !errors.Is(err, mysql.ErrNoWrappedKey) || got != nil {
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
		if err := s.Add(ctx, "k1", wrapped); !errors.Is(err, mysql.ErrWrappedKeyExists) {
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
	if err := s.Replace(ctx, "k1", []byte{9, 9}, []byte{7}); !errors.Is(err, mysql.ErrWrappedKeyChanged) {
		t.Fatalf("Replace with another old one: %v", err)
	}
	wrappedKeyIs(t, s, "k1", every)
	if err := s.Replace(ctx, "K1", every, []byte{7}); !errors.Is(err, mysql.ErrWrappedKeyChanged) {
		t.Fatalf("Replace with the wrapped key of another real key ID: %v", err)
	}
	wrappedKeyIs(t, s, "K1", []byte{1})
	if err := s.Replace(ctx, "unknown", every, []byte{7}); !errors.Is(err, mysql.ErrWrappedKeyChanged) {
		t.Fatalf("Replace for an unknown real key ID: %v", err)
	}
	noWrappedKey(t, s, "unknown")
	if err := s.Replace(ctx, "k1", every, []byte{7, 0, 7}); err != nil {
		t.Fatal(err)
	}
	wrappedKeyIs(t, s, "k1", []byte{7, 0, 7})
	if err := s.Replace(ctx, "k1", every, []byte{8}); !errors.Is(err, mysql.ErrWrappedKeyChanged) {
		t.Fatalf("Replace a second time: %v", err)
	}
	wrappedKeyIs(t, s, "k1", []byte{7, 0, 7})
	wrappedKeyIs(t, s, "K1", []byte{1})
}

// The columns hold a real key ID of 255 bytes and a wrapped key of 65535.
func TestWrappedKeySizes(t *testing.T) {
	ctx := context.Background()
	_, s := openWrappedKeys(t)
	id, wrapped := strings.Repeat("k", 255), bytes.Repeat([]byte{0xab}, 65535)
	if err := s.Add(ctx, id, wrapped); err != nil {
		t.Fatal(err)
	}
	wrappedKeyIs(t, s, id, wrapped)
	noWrappedKey(t, s, id[:254])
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
		"emptied wrapped key":            "UPDATE encryption_wrapped_keys SET wrapped_key = '' WHERE key_id = 'k1'",
		"empty real key ID":              "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('', 1, x'01')",
		"empty wrapped key":              "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k9', 1, '')",
		"no wrapped key":                 "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k9', 1, NULL)",
		"the same wrapping again":        "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', 1, x'01')",
		"a wrapping left out":            "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', 3, x'01')",
		"a first wrapping that is not 1": "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k9', 2, x'01')",
		"wrapping 0":                     "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k9', 0, x'01')",
		"replace":                        "REPLACE INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', 1, x'01')",
		"upsert":                         "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', 1, x'01') ON DUPLICATE KEY UPDATE wrapped_key = x'02'",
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
		if err := s.Replace(ctx, "k1", old, []byte{6}); !errors.Is(err, mysql.ErrWrappedKeyChanged) {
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

// A connection with READ UNCOMMITTED reads a wrapped key that another
// session has not committed. A provider that cached its real key would
// write values that nothing can read once the insert is rolled back. The
// store refuses such a connection.
func TestWrappedKeyStoreRefusesReadUncommitted(t *testing.T) {
	ctx := context.Background()
	admin, s := openWrappedKeys(t)
	if err := s.Add(ctx, "k0", []byte("committed")); err != nil {
		t.Fatal(err)
	}
	store := func(db *sql.DB) *mysql.WrappedKeyStore {
		t.Helper()
		s, err := mysql.NewWrappedKeyStore(db)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	dirty := connect(t, map[string]string{"transaction_isolation": "'READ-UNCOMMITTED'"})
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
		if got, err := store(dirty).Load(ctx, keyID); !errors.Is(err, mysql.ErrReadUncommitted) || got != nil {
			t.Fatalf("Load of %s with READ UNCOMMITTED: %x, %v", keyID, got, err)
		}
	}
	if err := store(dirty).Add(ctx, "k2", []byte{3}); !errors.Is(err, mysql.ErrReadUncommitted) {
		t.Fatalf("Add with READ UNCOMMITTED: %v", err)
	}
	if err := store(dirty).Replace(ctx, "k0", []byte("committed"), []byte{4}); !errors.Is(err, mysql.ErrReadUncommitted) {
		t.Fatalf("Replace with READ UNCOMMITTED: %v", err)
	}
	// The levels that read committed data do not see the row.
	for _, level := range []string{"READ-COMMITTED", "REPEATABLE-READ", "SERIALIZABLE"} {
		clean := store(connect(t, map[string]string{"transaction_isolation": "'" + level + "'", "innodb_lock_wait_timeout": "1"}))
		if level != "SERIALIZABLE" {
			// A serializable read of the key waits for the open insert.
			noWrappedKey(t, clean, "k1")
		}
		wrappedKeyIs(t, clean, "k0", []byte("committed"))
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	noWrappedKey(t, s, "k1")
	noWrappedKey(t, s, "k2")
	wrappedKeyIs(t, s, "k0", []byte("committed"))
}

// A success of Add or Replace means that the wrapped key is committed,
// also on a connection without autocommit: another session reads it after
// the writer's connection is closed. Load refuses such a connection.
func TestWrappedKeyWritesAreCommitted(t *testing.T) {
	ctx := context.Background()
	_, reader := openWrappedKeys(t)
	writerDB := connect(t, map[string]string{"autocommit": "0"})
	writerDB.SetMaxOpenConns(1)
	var autocommit int
	if err := writerDB.QueryRow("SELECT @@session.autocommit").Scan(&autocommit); err != nil || autocommit != 0 {
		t.Fatalf("autocommit is %d, %v", autocommit, err)
	}
	writer, err := mysql.NewWrappedKeyStore(writerDB)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Add(ctx, "k1", []byte{1}); err != nil {
		t.Fatal(err)
	}
	// Each success is visible to another session at once.
	wrappedKeyIs(t, reader, "k1", []byte{1})
	if err := writer.Replace(ctx, "k1", []byte{1}, []byte{2}); err != nil {
		t.Fatal(err)
	}
	wrappedKeyIs(t, reader, "k1", []byte{2})
	// A refusal commits nothing.
	if err := writer.Add(ctx, "k1", []byte{9}); !errors.Is(err, mysql.ErrWrappedKeyExists) {
		t.Fatal(err)
	}
	if err := writer.Replace(ctx, "k1", []byte{1}, []byte{9}); !errors.Is(err, mysql.ErrWrappedKeyChanged) {
		t.Fatal(err)
	}
	if got, err := writer.Load(ctx, "k1"); !errors.Is(err, mysql.ErrNoAutocommit) || got != nil {
		t.Fatalf("Load without autocommit: %x, %v", got, err)
	}
	if err := writerDB.Close(); err != nil {
		t.Fatal(err)
	}
	wrappedKeyIs(t, reader, "k1", []byte{2})
	var rows int
	if err := connect(t, nil).QueryRow("SELECT COUNT(*) FROM encryption_wrapped_keys").Scan(&rows); err != nil || rows != 2 {
		t.Fatalf("%d rows, %v; want the two that were reported as stored", rows, err)
	}
}
