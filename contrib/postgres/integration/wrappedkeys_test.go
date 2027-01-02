package integration_test

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/moznion/go-reseal/contrib/postgres"
)

func openWrappedKeys(t *testing.T) (*sql.DB, *postgres.WrappedKeyStore) {
	t.Helper()
	db := openDB(t)
	if _, err := db.Exec(postgres.WrappedKeySchema); err != nil {
		t.Fatal(err)
	}
	s, err := postgres.NewWrappedKeyStore(db, inSchema())
	if err != nil {
		t.Fatal(err)
	}
	return db, s
}

func wrappedKeyIs(t *testing.T, s *postgres.WrappedKeyStore, keyID string, want []byte) {
	t.Helper()
	got, err := s.Load(context.Background(), keyID)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%q: %x, %v; want %x", keyID, got, err, want)
	}
}

func noWrappedKey(t *testing.T, s *postgres.WrappedKeyStore, keyID string) {
	t.Helper()
	if got, err := s.Load(context.Background(), keyID); !errors.Is(err, postgres.ErrNoWrappedKey) || got != nil {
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
		if err := s.Add(ctx, "k1", wrapped); !errors.Is(err, postgres.ErrWrappedKeyExists) {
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
	if err := s.Replace(ctx, "k1", []byte{9, 9}, []byte{7}); !errors.Is(err, postgres.ErrWrappedKeyChanged) {
		t.Fatalf("Replace with another old one: %v", err)
	}
	wrappedKeyIs(t, s, "k1", every)
	if err := s.Replace(ctx, "K1", every, []byte{7}); !errors.Is(err, postgres.ErrWrappedKeyChanged) {
		t.Fatalf("Replace with the wrapped key of another real key ID: %v", err)
	}
	wrappedKeyIs(t, s, "K1", []byte{1})
	if err := s.Replace(ctx, "unknown", every, []byte{7}); !errors.Is(err, postgres.ErrWrappedKeyChanged) {
		t.Fatalf("Replace for an unknown real key ID: %v", err)
	}
	noWrappedKey(t, s, "unknown")
	if err := s.Replace(ctx, "k1", every, []byte{7, 0, 7}); err != nil {
		t.Fatal(err)
	}
	wrappedKeyIs(t, s, "k1", []byte{7, 0, 7})
	if err := s.Replace(ctx, "k1", every, []byte{8}); !errors.Is(err, postgres.ErrWrappedKeyChanged) {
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
		"every wrapped key overwritten":  "UPDATE encryption_wrapped_keys SET wrapped_key = '\\x01'::bytea",
		"emptied wrapped key":            "UPDATE encryption_wrapped_keys SET wrapped_key = ''::bytea WHERE key_id = 'k1'",
		"empty real key ID":              "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('', 1, '\\x01'::bytea)",
		"empty wrapped key":              "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k9', 1, ''::bytea)",
		"too large wrapped key":          "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k9', 1, decode(repeat('00', 65537), 'hex'))",
		"no wrapped key":                 "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k9', 1, NULL)",
		"the same wrapping again":        "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', 1, '\\x01'::bytea)",
		"a wrapping left out":            "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', 3, '\\x01'::bytea)",
		"a first wrapping that is not 1": "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k9', 2, '\\x01'::bytea)",
		"wrapping 0":                     "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k9', 0, '\\x01'::bytea)",
		"truncate":                       "TRUNCATE encryption_wrapped_keys",
		"upsert":                         "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', 1, '\\x01'::bytea) ON CONFLICT (key_id, wrapping) DO UPDATE SET wrapped_key = EXCLUDED.wrapped_key",
	} {
		_, err := db.Exec(statement)
		if err == nil {
			t.Errorf("%s: the database accepted %s", why, statement)
			continue
		}
		// A trigger raises P0001 and a constraint is of class 23. Any other
		// error, as for a typing mistake in the statement, shows nothing
		// about the table.
		var refused *pgconn.PgError
		if !errors.As(err, &refused) || refused.Code != "P0001" && !strings.HasPrefix(refused.Code, "23") {
			t.Errorf("%s: no trigger and no constraint refused %s: %v", why, statement, err)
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
		if err := s.Replace(ctx, "k1", old, []byte{6}); !errors.Is(err, postgres.ErrWrappedKeyChanged) {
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
	if _, err := db.Exec("INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', 4, '\\x010203'::bytea)"); err != nil {
		t.Fatal(err)
	}
	wrappedKeyIs(t, s, "k1", first)
	if got := history(); len(got) != 4 {
		t.Fatalf("history %x", got)
	}
}

// A success of Add or Replace means that the wrapped key is committed,
// also when the pool's connection was left inside a transaction: another
// session reads it at once, and after the writer's connection is closed.
func TestWrappedKeyWritesAreCommitted(t *testing.T) {
	ctx := context.Background()
	db, reader := openWrappedKeys(t)
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Somebody began a transaction on the connection the store gets.
	if _, err := conn.ExecContext(ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	writerDB := sql.OpenDB(pinned{conn})
	writer, err := postgres.NewWrappedKeyStore(writerDB, inSchema())
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Add(ctx, "k1", []byte{1}); err != nil {
		t.Fatal(err)
	}
	wrappedKeyIs(t, reader, "k1", []byte{1})
	if err := writer.Replace(ctx, "k1", []byte{1}, []byte{2}); err != nil {
		t.Fatal(err)
	}
	wrappedKeyIs(t, reader, "k1", []byte{2})
	// A refusal commits nothing.
	if err := writer.Add(ctx, "k1", []byte{9}); !errors.Is(err, postgres.ErrWrappedKeyExists) {
		t.Fatal(err)
	}
	if err := writer.Replace(ctx, "k1", []byte{1}, []byte{9}); !errors.Is(err, postgres.ErrWrappedKeyChanged) {
		t.Fatal(err)
	}
	_ = writerDB.Close()
	_ = conn.Close()
	wrappedKeyIs(t, reader, "k1", []byte{2})
}

// pinned is a pool of the one connection it holds.
type pinned struct{ conn *sql.Conn }

func (p pinned) Connect(context.Context) (driver.Conn, error) {
	var c driver.Conn
	err := p.conn.Raw(func(raw any) error {
		c = unclosed{raw.(driver.Conn)}
		return nil
	})
	return c, err
}
func (p pinned) Driver() driver.Driver { return nil }

// unclosed leaves closing the connection to the pool it was taken from.
type unclosed struct{ driver.Conn }

func (unclosed) Close() error { return nil }

// A temporary table ends with its session; a crash empties an unlogged table.
// The store neither reads a wrapped key from such a table nor stores the
// only copy of a real key there.
func TestWrappedKeysNeedAPermanentTable(t *testing.T) {
	ctx := context.Background()
	db, s := openWrappedKeys(t)
	db.SetMaxOpenConns(1) // the temporary table belongs to this connection
	if err := s.Add(ctx, "k1", []byte{1}); err != nil {
		t.Fatal(err)
	}
	refused := func(why string, s *postgres.WrappedKeyStore) {
		t.Helper()
		if got, err := s.Load(ctx, "k1"); !errors.Is(err, postgres.ErrNotPermanent) || got != nil {
			t.Fatalf("%s: Load returned %x, %v", why, got, err)
		}
		if err := s.Add(ctx, "k2", []byte{2}); !errors.Is(err, postgres.ErrNotPermanent) {
			t.Fatalf("%s: Add returned %v", why, err)
		}
		if err := s.Replace(ctx, "k1", []byte{1}, []byte{3}); !errors.Is(err, postgres.ErrNotPermanent) {
			t.Fatalf("%s: Replace returned %v", why, err)
		}
	}
	if _, err := db.Exec("CREATE TEMPORARY TABLE encryption_wrapped_keys (LIKE encryption_wrapped_keys INCLUDING DEFAULTS)"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', 1, '\\x09')"); err != nil {
		t.Fatal(err)
	}
	temporary, err := postgres.NewWrappedKeyStore(db, postgres.InSchema("pg_temp"))
	if err != nil {
		t.Fatal(err)
	}
	refused("a temporary table", temporary)
	wrappedKeyIs(t, s, "k1", []byte{1}) // it does not stand in for the table of the schema
	var rows int
	if err := db.QueryRow("SELECT count(*) FROM pg_temp.encryption_wrapped_keys").Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("%d rows in the temporary table, %v: a wrapped key was stored there", rows, err)
	}
	if _, err := db.Exec("DROP TABLE pg_temp.encryption_wrapped_keys"); err != nil {
		t.Fatal(err)
	}
	wrappedKeyIs(t, s, "k1", []byte{1})
	noWrappedKey(t, s, "k2")

	if _, err := db.Exec("ALTER TABLE encryption_wrapped_keys SET UNLOGGED"); err != nil {
		t.Fatal(err)
	}
	refused("an unlogged table", s)
}

// A wrapped key of the largest size is stored and loaded. A larger one, which
// a table without the limit can hold, is refused and not fetched: whoever can
// add a row must not exhaust the memory of the processes that load it.
func TestTooLargeWrappedKeyIsNotFetched(t *testing.T) {
	ctx := context.Background()
	db, s := openWrappedKeys(t)
	largest := bytes.Repeat([]byte{7}, 65536)
	if err := s.Add(ctx, "k1", largest); err != nil {
		t.Fatal(err)
	}
	wrappedKeyIs(t, s, "k1", largest)

	exec(t, db, "ALTER TABLE encryption_wrapped_keys DROP CONSTRAINT encryption_wrapped_keys_wrapped_key_check")
	const add = "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) VALUES ('k1', $1, decode(repeat('00', $2), 'hex'))"
	exec(t, db, add, 2, 65537)
	if got, err := s.Load(ctx, "k1"); !errors.Is(err, postgres.ErrWrappedKeyTooLarge) || got != nil {
		t.Fatalf("65537 bytes: %d bytes, %v", len(got), err)
	}
	const size = 64 << 20
	exec(t, db, add, 3, size)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, err := s.Load(ctx, "k1")
	runtime.ReadMemStats(&after)
	if !errors.Is(err, postgres.ErrWrappedKeyTooLarge) || got != nil {
		t.Fatalf("%d bytes: %d bytes, %v", size, len(got), err)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > size/8 {
		t.Fatalf("Load allocated %d bytes for a wrapped key it refuses", n)
	}
	// The administrator adds the earlier one again.
	exec(t, db, "INSERT INTO encryption_wrapped_keys (key_id, wrapping, wrapped_key) SELECT key_id, 4, wrapped_key FROM encryption_wrapped_keys WHERE key_id = 'k1' AND wrapping = 1")
	wrappedKeyIs(t, s, "k1", largest)
}
