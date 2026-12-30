package integration_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/moznion/go-reseal/contrib/postgres"
	"github.com/moznion/go-reseal/managed"
)

func openIdentities(t *testing.T) (*sql.DB, *postgres.IdentityStore) {
	t.Helper()
	db := openDB(t)
	if _, err := db.Exec(postgres.IdentitySchema); err != nil {
		t.Fatal(err)
	}
	s, err := postgres.NewIdentityStore(db)
	if err != nil {
		t.Fatal(err)
	}
	return db, s
}

func claim(t *testing.T, s *postgres.IdentityStore, keyID string, print byte, want error) {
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
	claim(t, s, "", 3, postgres.ErrInvalidArgument)
	if n := identityRows(t, db); n != 2 {
		t.Fatalf("%d rows, want 2", n)
	}
	// Another store on the same table, as another process has it.
	other, err := postgres.NewIdentityStore(db)
	if err != nil {
		t.Fatal(err)
	}
	claim(t, other, "k1", 1, nil)
	claim(t, other, "k3", 2, managed.ErrKeyIdentityConflict)
	claim(t, other, "k3", 3, nil)
	if _, err := postgres.NewIdentityStore(nil); !errors.Is(err, postgres.ErrInvalidArgument) {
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
		"another key":             {"UPDATE encryption_key_identities SET fingerprint = $1", []any{two}},
		"another real key ID":     {"UPDATE encryption_key_identities SET key_id = 'other'", nil},
		"a second ID for the key": {"INSERT INTO encryption_key_identities (key_id, fingerprint) VALUES ('k2', $1)", []any{one}},
		"a second key for the ID": {"INSERT INTO encryption_key_identities (key_id, fingerprint) VALUES ('k1', $1)", []any{two}},
		"a short fingerprint":     {"INSERT INTO encryption_key_identities (key_id, fingerprint) VALUES ('k3', $1)", []any{two[:31]}},
		"a long fingerprint":      {"INSERT INTO encryption_key_identities (key_id, fingerprint) VALUES ('k3', $1)", []any{append(two[:32:32], 0)}},
		"an empty real key ID":    {"INSERT INTO encryption_key_identities (key_id, fingerprint) VALUES ('', $1)", []any{two}},
		"truncate":                {"TRUNCATE encryption_key_identities", nil},
		"replaced on conflict":    {"INSERT INTO encryption_key_identities (key_id, fingerprint) VALUES ('k1', $1) ON CONFLICT (key_id) DO UPDATE SET fingerprint = EXCLUDED.fingerprint", []any{two}},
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

// A temporary table of the same name comes before every schema of the
// search_path, and a crash empties an unlogged table: the store confirms
// no identity from such a table and records none there.
func TestIdentitiesNeedAPermanentTable(t *testing.T) {
	db, s := openIdentities(t)
	db.SetMaxOpenConns(1) // the temporary table belongs to this connection
	claim(t, s, "k1", 1, nil)
	if _, err := db.Exec("CREATE TEMPORARY TABLE encryption_key_identities (LIKE encryption_key_identities INCLUDING ALL)"); err != nil {
		t.Fatal(err)
	}
	claim(t, s, "k1", 1, postgres.ErrNotPermanent)
	claim(t, s, "k2", 1, postgres.ErrNotPermanent) // the key of k1, which the empty table does not know
	var rows int
	if err := db.QueryRow("SELECT count(*) FROM pg_temp.encryption_key_identities").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("%d rows in the temporary table, %v", rows, err)
	}
	if _, err := db.Exec("DROP TABLE pg_temp.encryption_key_identities"); err != nil {
		t.Fatal(err)
	}
	claim(t, s, "k2", 1, managed.ErrKeyIdentityConflict)
	if _, err := db.Exec("ALTER TABLE encryption_key_identities SET UNLOGGED"); err != nil {
		t.Fatal(err)
	}
	claim(t, s, "k1", 1, postgres.ErrNotPermanent)
}

// With InSchema the store reaches the table of the named schema, whatever
// the search_path says.
func TestIdentitiesInSchema(t *testing.T) {
	db, s := openIdentities(t)
	var schema string
	if err := db.QueryRow("SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	claim(t, s, "k1", 1, nil)
	db.SetMaxOpenConns(1)
	in, err := postgres.NewIdentityStore(db, postgres.InSchema(schema))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("SET search_path = pg_catalog"); err != nil {
		t.Fatal(err)
	}
	claim(t, in, "k1", 1, nil)
	claim(t, in, "k2", 1, managed.ErrKeyIdentityConflict)
	if err := s.Claim(context.Background(), "k1", [32]byte{1}); err == nil {
		t.Fatal("the store without a schema found the table outside the search_path")
	}
}
