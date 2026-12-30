package mysql_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"

	"github.com/moznion/go-reseal/contrib/mysql"
	"github.com/moznion/go-reseal/managed"
)

func openIdentities(t *testing.T) (*sql.DB, *mysql.IdentityStore) {
	t.Helper()
	db := openDB(t)
	for _, statement := range mysql.IdentitySchema {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	s, err := mysql.NewIdentityStore(db)
	if err != nil {
		t.Fatal(err)
	}
	return db, s
}

func claim(t *testing.T, s *mysql.IdentityStore, keyID string, print byte, want error) {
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
	claim(t, s, "", 3, mysql.ErrInvalidArgument)
	if n := identityRows(t, db); n != 2 {
		t.Fatalf("%d rows, want 2", n)
	}
	// Another store on the same table, as another process has it.
	other, err := mysql.NewIdentityStore(db)
	if err != nil {
		t.Fatal(err)
	}
	claim(t, other, "k1", 1, nil)
	claim(t, other, "k3", 2, managed.ErrKeyIdentityConflict)
	claim(t, other, "k3", 3, nil)
	if _, err := mysql.NewIdentityStore(nil); !errors.Is(err, mysql.ErrInvalidArgument) {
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
		"replace":                 {"REPLACE INTO encryption_key_identities (key_id, fingerprint) VALUES ('k1', ?)", []any{two}},
		"updated on a duplicate":  {"INSERT INTO encryption_key_identities (key_id, fingerprint) VALUES ('k1', ?) ON DUPLICATE KEY UPDATE fingerprint = VALUES(fingerprint)", []any{two}},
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

// A temporary table of the same name stands in for the table on its
// connection, also for a name with a database: the store confirms no
// identity from it and records none there.
func TestIdentitiesNeedAPermanentTable(t *testing.T) {
	db, s := openIdentities(t)
	db.SetMaxOpenConns(1) // the temporary table belongs to this connection
	claim(t, s, "k1", 1, nil)
	in, err := mysql.NewIdentityStore(db, mysql.InDatabase(os.Getenv("RESEAL_TEST_DATABASE")))
	if err != nil {
		t.Fatal(err)
	}
	claim(t, in, "k1", 1, nil)
	claim(t, in, "k2", 1, managed.ErrKeyIdentityConflict)
	if _, err := db.Exec("CREATE TEMPORARY TABLE encryption_key_identities (key_id VARBINARY(255) NOT NULL PRIMARY KEY, fingerprint VARBINARY(32) NOT NULL) ENGINE=InnoDB"); err != nil {
		t.Fatal(err)
	}
	for _, store := range []*mysql.IdentityStore{s, in} {
		claim(t, store, "k1", 1, mysql.ErrUnusableTable)
		claim(t, store, "k2", 1, mysql.ErrUnusableTable) // the key of k1, which the empty table does not know
	}
	if n := identityRows(t, db); n != 0 {
		t.Fatalf("%d rows in the temporary table", n)
	}
	if _, err := db.Exec("DROP TEMPORARY TABLE encryption_key_identities"); err != nil {
		t.Fatal(err)
	}
	claim(t, s, "k2", 1, managed.ErrKeyIdentityConflict)
}

// A confirmed claim is committed, also on a connection without autocommit:
// another session reads it at once and after the writer's connection is
// closed. A refusal commits nothing.
func TestIdentityClaimsAreCommitted(t *testing.T) {
	readerDB, reader := openIdentities(t)
	writerDB := connect(t, map[string]string{"autocommit": "0"})
	writerDB.SetMaxOpenConns(1)
	var autocommit int
	if err := writerDB.QueryRow("SELECT @@session.autocommit").Scan(&autocommit); err != nil || autocommit != 0 {
		t.Fatalf("autocommit is %d, %v", autocommit, err)
	}
	writer, err := mysql.NewIdentityStore(writerDB)
	if err != nil {
		t.Fatal(err)
	}
	claim(t, writer, "k1", 1, nil)
	if n := identityRows(t, readerDB); n != 1 {
		t.Fatalf("another session reads %d rows after the claim, want 1", n)
	}
	claim(t, reader, "k1", 1, nil)
	claim(t, reader, "k2", 1, managed.ErrKeyIdentityConflict)
	// The same connection again: nothing of the claim before is pending.
	claim(t, writer, "k1", 1, nil)
	claim(t, writer, "k1", 9, managed.ErrKeyIdentityConflict)
	claim(t, writer, "k2", 1, managed.ErrKeyIdentityConflict)
	claim(t, writer, "k2", 2, nil)
	if n := identityRows(t, readerDB); n != 2 {
		t.Fatalf("another session reads %d rows, want 2", n)
	}
	if err := writerDB.Close(); err != nil {
		t.Fatal(err)
	}
	if n := identityRows(t, readerDB); n != 2 {
		t.Fatalf("%d rows after the writer's connection was closed, want 2", n)
	}
}
