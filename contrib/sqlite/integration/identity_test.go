package integration_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/moznion/go-reseal/contrib/sqlite"
	"github.com/moznion/go-reseal/managed"
)

func openIdentities(t *testing.T) (*sql.DB, *sqlite.IdentityStore) {
	t.Helper()
	db := open(t, filepath.Join(t.TempDir(), "identities.db"), "rwc")
	for _, statement := range sqlite.IdentitySchema {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	s, err := sqlite.NewIdentityStore(db)
	if err != nil {
		t.Fatal(err)
	}
	return db, s
}

func claim(t *testing.T, s *sqlite.IdentityStore, keyID string, print byte, want error) {
	t.Helper()
	if err := s.Claim(context.Background(), keyID, [32]byte{print}); !errors.Is(err, want) {
		t.Fatalf("Claim(%q, %d) returned %v, want %v", keyID, print, err, want)
	}
}

func identityRows(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRow("SELECT count(*) FROM encryption_key_identities").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A real key ID is recorded with one key and a key with one real key ID;
// a claim that contradicts the record fails and records nothing.
func TestIdentityStore(t *testing.T) {
	db, s := openIdentities(t)
	claim(t, s, "k1", 1, nil)
	claim(t, s, "k1", 1, nil)
	claim(t, s, "k2", 2, nil)
	claim(t, s, "k1", 9, managed.ErrKeyIdentityConflict) // another key for the ID
	claim(t, s, "k3", 1, managed.ErrKeyIdentityConflict) // another ID for the key
	claim(t, s, "k2", 1, managed.ErrKeyIdentityConflict) // both recorded, not together
	claim(t, s, "", 3, sqlite.ErrInvalidArgument)
	if n := identityRows(t, db); n != 2 {
		t.Fatalf("%d rows, want 2", n)
	}
	// Another store on the same table, as another process has it.
	other, err := sqlite.NewIdentityStore(db)
	if err != nil {
		t.Fatal(err)
	}
	claim(t, other, "k1", 1, nil)
	claim(t, other, "k3", 2, managed.ErrKeyIdentityConflict)
	claim(t, other, "k3", 3, nil)
	if _, err := sqlite.NewIdentityStore(nil); !errors.Is(err, sqlite.ErrInvalidArgument) {
		t.Fatalf("a nil database: %v", err)
	}
}

// Of the claims that arrive at the same time for one key under several
// real key IDs, or for one real key ID with several keys, exactly one is
// recorded, and every other one fails.
func TestIdentityClaimsAtTheSameTime(t *testing.T) {
	db, s := openIdentities(t)
	for round, pair := range []func(i int) (string, byte){
		func(i int) (string, byte) { return fmt.Sprintf("shared-%d", i), 200 },
		func(i int) (string, byte) { return "replaced", byte(100 + i) },
	} {
		const claims = 12
		var (
			wg       sync.WaitGroup
			mu       sync.Mutex
			recorded int
		)
		for i := range claims {
			wg.Add(1)
			go func() {
				defer wg.Done()
				keyID, print := pair(i)
				err := s.Claim(context.Background(), keyID, [32]byte{print})
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					recorded++
				}
			}()
		}
		wg.Wait()
		if recorded > 1 {
			t.Fatalf("round %d: %d claims were recorded, want 1 at most", round, recorded)
		}
		// A deadlock or a busy file can refuse all of them; the record
		// then holds none, and the next claim is recorded.
		if want := round + recorded; identityRows(t, db) > round+1 || identityRows(t, db) < want {
			t.Fatalf("round %d: %d rows", round, identityRows(t, db))
		}
		keyID, print := pair(0)
		if recorded == 0 {
			claim(t, s, keyID, print, nil)
		}
	}
	if n := identityRows(t, db); n != 2 {
		t.Fatalf("%d rows, want 2", n)
	}
}

// The table refuses a change of a recorded identity, with plain SQL too.
func TestIdentitySchemaRefuses(t *testing.T) {
	db, s := openIdentities(t)
	claim(t, s, "k1", 1, nil)
	one, two := make([]byte, 32), make([]byte, 32)
	one[0], two[0] = 1, 2
	for why, c := range map[string]struct {
		statement string
		args      []any
	}{
		"delete":                  {"DELETE FROM encryption_key_identities", nil},
		"another key":             {"UPDATE encryption_key_identities SET fingerprint = ?", []any{two}},
		"another real key ID":     {"UPDATE encryption_key_identities SET key_id = 'other'", nil},
		"a second ID for the key": {"INSERT INTO encryption_key_identities (key_id, fingerprint) VALUES ('k2', ?)", []any{one}},
		"a second key for the ID": {"INSERT INTO encryption_key_identities (key_id, fingerprint) VALUES ('k1', ?)", []any{two}},
		"a short fingerprint":     {"INSERT INTO encryption_key_identities (key_id, fingerprint) VALUES ('k3', ?)", []any{two[:31]}},
		"a long fingerprint":      {"INSERT INTO encryption_key_identities (key_id, fingerprint) VALUES ('k3', ?)", []any{append(two[:32:32], 0)}},
		"an empty real key ID":    {"INSERT INTO encryption_key_identities (key_id, fingerprint) VALUES ('', ?)", []any{two}},
		"replace":                 {"INSERT OR REPLACE INTO encryption_key_identities (key_id, fingerprint) VALUES ('k1', ?)", []any{two}},
		"replace by the key":      {"INSERT OR REPLACE INTO encryption_key_identities (key_id, fingerprint) VALUES ('k2', ?)", []any{one}},
		"text for a fingerprint":  {"INSERT INTO encryption_key_identities (key_id, fingerprint) VALUES ('k3', '0123456789abcdef0123456789abcdef')", nil},
	} {
		if _, err := db.Exec(c.statement, c.args...); err == nil {
			t.Fatalf("%s: the table accepted it", why)
		}
	}
	claim(t, s, "k1", 1, nil)
	claim(t, s, "k1", 2, managed.ErrKeyIdentityConflict)
	if n := identityRows(t, db); n != 1 {
		t.Fatalf("%d rows, want 1", n)
	}
}

// A temporary table of the same name does not stand in for the table: the
// statements name the main database.
func TestIdentitiesIgnoreATemporaryTable(t *testing.T) {
	db, s := openIdentities(t)
	db.SetMaxOpenConns(1) // the temporary table belongs to this connection
	claim(t, s, "k1", 1, nil)
	if _, err := db.Exec("CREATE TEMPORARY TABLE encryption_key_identities (key_id TEXT PRIMARY KEY, fingerprint BLOB)"); err != nil {
		t.Fatal(err)
	}
	claim(t, s, "k2", 1, managed.ErrKeyIdentityConflict)
	claim(t, s, "k1", 1, nil)
	if n := identityRows(t, db); n != 0 {
		t.Fatalf("%d rows in the temporary table", n)
	}
}

// A connection that reads uncommitted rows is refused: it could confirm an
// identity that is rolled back afterwards.
func TestIdentitiesRefuseReadUncommitted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identities.db")
	admin := open(t, path, "rwc")
	for _, statement := range sqlite.IdentitySchema {
		exec(t, admin, statement)
	}
	s, err := sqlite.NewIdentityStore(open(t, path, "rw", "read_uncommitted(1)"))
	if err != nil {
		t.Fatal(err)
	}
	claim(t, s, "k1", 1, sqlite.ErrReadUncommitted)
	if n := identityRows(t, admin); n != 0 {
		t.Fatalf("%d rows", n)
	}
}

// The store makes its connection write commits through to disk, also when
// the pool was opened with a weaker setting, and confirms nothing in a
// file that keeps no journal on disk.
func TestIdentityClaimsAreWrittenThroughToDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identities.db")
	setup := open(t, path, "rwc")
	for _, statement := range sqlite.IdentitySchema {
		if _, err := setup.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	print := byte(0)
	for _, mode := range []string{"DELETE", "WAL"} {
		print++
		db := open(t, path, "rw", "synchronous(OFF)", "journal_mode("+mode+")")
		db.SetMaxOpenConns(1)
		var before, after, fullfsync int
		if err := db.QueryRow("PRAGMA synchronous").Scan(&before); err != nil || before != 0 {
			t.Fatalf("%s: synchronous %d, %v before", mode, before, err)
		}
		s, err := sqlite.NewIdentityStore(db)
		if err != nil {
			t.Fatal(err)
		}
		claim(t, s, "k-"+mode, print, nil)
		if err := db.QueryRow("PRAGMA synchronous").Scan(&after); err != nil || after != 3 {
			t.Fatalf("%s: synchronous %d, %v after, want 3 (EXTRA)", mode, after, err)
		}
		if err := db.QueryRow("PRAGMA fullfsync").Scan(&fullfsync); err != nil || fullfsync != 1 {
			t.Fatalf("%s: fullfsync %d, %v after, want 1", mode, fullfsync, err)
		}
		if n := identityRows(t, setup); n != int(print) {
			t.Fatalf("%s: another connection reads %d rows, want %d", mode, n, print)
		}
		_ = db.Close()
	}
	exec(t, setup, "PRAGMA journal_mode = DELETE")
	for _, mode := range []string{"OFF", "MEMORY"} {
		db := open(t, path, "rw", "journal_mode("+mode+")")
		db.SetMaxOpenConns(1)
		s, err := sqlite.NewIdentityStore(db)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Claim(context.Background(), "k-"+mode, [32]byte{9}); err == nil || errors.Is(err, managed.ErrKeyIdentityConflict) {
			t.Fatalf("journal_mode %s: got %v, want a refusal", mode, err)
		}
		_ = db.Close()
	}
	if n := identityRows(t, setup); n != 2 {
		t.Fatalf("%d rows after the refused claims, want 2", n)
	}
}
