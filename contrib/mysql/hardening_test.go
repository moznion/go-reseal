package mysql_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"os"
	"strings"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"

	"github.com/moznion/go-reseal/contrib/mysql"
)

func TestInDatabaseRefusesNamesItCannotQuote(t *testing.T) {
	db, err := sql.Open("mysql", "u@tcp(invalid.invalid:1)/none")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for _, name := range []string{"", "a`b", "a'b", `a"b`, `a\b`, "a\x00b", "\xff", strings.Repeat("a", 65)} {
		if _, err := mysql.NewIdentityStore(db, mysql.InDatabase(name)); !errors.Is(err, mysql.ErrInvalidArgument) {
			t.Errorf("IdentityStore, %q: %v", name, err)
		}
		if _, err := mysql.NewKeyStore(db, mysql.InDatabase(name)); !errors.Is(err, mysql.ErrInvalidArgument) {
			t.Errorf("KeyStore, %q: %v", name, err)
		}
		if _, err := mysql.NewWrappedKeyStore(db, mysql.InDatabase(name)); !errors.Is(err, mysql.ErrInvalidArgument) {
			t.Errorf("WrappedKeyStore, %q: %v", name, err)
		}
	}
	for _, name := range []string{"reseal", "Reseal-1", "名前", strings.Repeat("a", 64)} {
		if _, err := mysql.NewKeyStore(db, mysql.InDatabase(name), nil); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// elsewhere opens a pool whose default database is another one than the
// test's, with tables of the same names that hold other rows.
func elsewhere(t *testing.T, db *sql.DB) *sql.DB {
	t.Helper()
	other := os.Getenv("RESEAL_TEST_DATABASE") + "_other"
	exec(t, db, "CREATE DATABASE "+other)
	t.Cleanup(func() { _, _ = db.Exec("DROP DATABASE " + other) })
	cfg, err := mysqldriver.ParseDSN(os.Getenv("RESEAL_TEST_MYSQL_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.DBName = other
	pool, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	for _, statement := range mysql.KeySetSchema {
		exec(t, pool, statement)
	}
	exec(t, pool, "INSERT INTO encryption_key_sets (key_name, revision) VALUES ('pii', 99)")
	return pool
}

// With InDatabase the statements reach the tables of the named database,
// whatever the default database of the connection is.
func TestInDatabaseNamesTheTables(t *testing.T) {
	db := openKeyDB(t)
	for _, statement := range mysql.WrappedKeySchema {
		exec(t, db, statement)
	}
	name := os.Getenv("RESEAL_TEST_DATABASE")
	exec(t, db, "INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	pool := elsewhere(t, db)
	ctx := context.Background()

	keys, err := mysql.NewKeyStore(pool, mysql.InDatabase(name))
	if err != nil {
		t.Fatal(err)
	}
	if states, err := keys.Load(ctx, []string{"pii"}); err != nil || len(states) != 1 || states[0].Revision != 1 {
		t.Fatalf("got %v, %v, want the row of the named database", states, err)
	}

	wrapped, err := mysql.NewWrappedKeyStore(pool, mysql.InDatabase(name))
	if err != nil {
		t.Fatal(err)
	}
	if err := wrapped.Add(ctx, "k", []byte("w1")); err != nil {
		t.Fatal(err)
	}
	if err := wrapped.Replace(ctx, "k", []byte("w1"), []byte("w2")); err != nil {
		t.Fatal(err)
	}
	if got, err := wrapped.Load(ctx, "k"); err != nil || string(got) != "w2" {
		t.Fatalf("got %q, %v", got, err)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM encryption_wrapped_keys").Scan(&n); err != nil || n != 2 {
		t.Fatalf("the named database holds %d wrapped keys, %v", n, err)
	}
}

// A temporary table of the session is found before the permanent table,
// also when the statement names the database. Nothing is read from it or
// stored in it.
func TestTemporaryTablesAreRefused(t *testing.T) {
	db := openKeyDB(t)
	for _, statement := range mysql.WrappedKeySchema {
		exec(t, db, statement)
	}
	exec(t, db, "INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	name := os.Getenv("RESEAL_TEST_DATABASE")
	ctx := context.Background()

	for _, opts := range [][]mysql.Option{nil, {mysql.InDatabase(name)}} {
		// One connection, so that every call meets the temporary tables.
		pool := connect(t, nil)
		pool.SetMaxOpenConns(1)
		keys, err := mysql.NewKeyStore(pool, opts...)
		if err != nil {
			t.Fatal(err)
		}
		wrapped, err := mysql.NewWrappedKeyStore(pool, opts...)
		if err != nil {
			t.Fatal(err)
		}
		for _, table := range []string{"encryption_key_sets", "encryption_key_versions"} {
			exec(t, pool, "CREATE TEMPORARY TABLE "+table+" AS SELECT * FROM "+name+"."+table)
			if states, err := keys.Load(ctx, []string{"pii"}); !errors.Is(err, mysql.ErrUnusableTable) || states != nil {
				t.Fatalf("%s: got %v, %v, want ErrUnusableTable", table, states, err)
			}
			exec(t, pool, "DROP TEMPORARY TABLE "+table)
		}
		if states, err := keys.Load(ctx, []string{"pii"}); err != nil || len(states) != 1 {
			t.Fatalf("after: got %v, %v", states, err)
		}

		exec(t, pool, "CREATE TEMPORARY TABLE encryption_wrapped_keys (key_id VARBINARY(255) NOT NULL, wrapping BIGINT NOT NULL, wrapped_key BLOB NOT NULL, PRIMARY KEY (key_id, wrapping)) ENGINE=InnoDB")
		if err := wrapped.Add(ctx, "new", []byte("w")); !errors.Is(err, mysql.ErrUnusableTable) {
			t.Fatalf("Add: %v, want ErrUnusableTable", err)
		}
		if _, err := wrapped.Load(ctx, "new"); !errors.Is(err, mysql.ErrUnusableTable) {
			t.Fatalf("Load: %v, want ErrUnusableTable", err)
		}
		if err := wrapped.Replace(ctx, "new", []byte("w"), []byte("x")); !errors.Is(err, mysql.ErrUnusableTable) {
			t.Fatalf("Replace: %v, want ErrUnusableTable", err)
		}
		exec(t, pool, "DROP TEMPORARY TABLE encryption_wrapped_keys")
		noWrappedKey(t, wrapped, "new")
	}
}

// A view and a table of an engine without transactions are no table of the
// store either.
func TestViewsAndOtherEnginesAreRefused(t *testing.T) {
	db := openKeyDB(t)
	exec(t, db, "INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	other := os.Getenv("RESEAL_TEST_DATABASE") + "_v"
	exec(t, db, "CREATE DATABASE "+other)
	t.Cleanup(func() { _, _ = db.Exec("DROP DATABASE " + other) })
	s, err := mysql.NewKeyStore(db, mysql.InDatabase(other))
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"encryption_key_sets", "encryption_key_versions"} {
		exec(t, db, "CREATE VIEW "+other+"."+table+" AS SELECT * FROM "+table)
	}
	if states, err := s.Load(context.Background(), []string{"pii"}); !errors.Is(err, mysql.ErrUnusableTable) || states != nil {
		t.Fatalf("views: got %v, %v, want ErrUnusableTable", states, err)
	}
	for _, table := range []string{"encryption_key_sets", "encryption_key_versions"} {
		exec(t, db, "DROP VIEW "+other+"."+table)
		exec(t, db, "CREATE TABLE "+other+"."+table+" ENGINE=MyISAM AS SELECT * FROM "+table)
	}
	if states, err := s.Load(context.Background(), []string{"pii"}); !errors.Is(err, mysql.ErrUnusableTable) || states != nil {
		t.Fatalf("MyISAM: got %v, %v, want ErrUnusableTable", states, err)
	}
}

// What the server says about the table decides, before any row is read.
func TestTableDescriptionsThatAreRefused(t *testing.T) {
	for name, ddl := range map[string]string{
		"temporary":      "CREATE TEMPORARY TABLE `t` (\n  `a` int\n) ENGINE=InnoDB",
		"MyISAM":         "CREATE TABLE `t` (\n  `a` int\n) ENGINE=MyISAM",
		"MEMORY":         "CREATE TABLE `t` (\n  `a` int\n) ENGINE=MEMORY",
		"no engine":      "CREATE TABLE `t` (\n  `a` int\n)",
		"something else": "CREATE VIEW `t` AS select 1",
	} {
		fake := &fakeDB{ddl: ddl, rows: [][]driver.Value{good("pii", 1)}}
		if states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"pii"}); !errors.Is(err, mysql.ErrUnusableTable) || states != nil {
			t.Errorf("%s: got %v, %v, want ErrUnusableTable", name, states, err)
		}
		if n := fake.queries.Load(); n != 0 {
			t.Errorf("%s: %d queries for rows, want none", name, n)
		}
	}
}
