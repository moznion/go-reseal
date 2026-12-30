package mysql_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	driver "github.com/go-sql-driver/mysql"

	"github.com/moznion/go-reseal/contrib/mysql"
)

func TestInDatabaseRefusesNamesItCannotQuote(t *testing.T) {
	db, err := sql.Open("mysql", "u@tcp(invalid.invalid:1)/none")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for _, name := range []string{"", "a`b", "a'b", `a"b`, `a\b`, "a\x00b", "\xff", strings.Repeat("a", 65)} {
		if _, err := mysql.NewAllocator(db, mysql.InDatabase(name)); !errors.Is(err, mysql.ErrInvalidArgument) {
			t.Errorf("Allocator, %q: %v", name, err)
		}
		if _, err := mysql.NewKeyStore(db, mysql.InDatabase(name)); !errors.Is(err, mysql.ErrInvalidArgument) {
			t.Errorf("KeyStore, %q: %v", name, err)
		}
		if _, err := mysql.NewWrappedKeyStore(db, mysql.InDatabase(name)); !errors.Is(err, mysql.ErrInvalidArgument) {
			t.Errorf("WrappedKeyStore, %q: %v", name, err)
		}
	}
	for _, name := range []string{"reseal", "Reseal-1", "名前", strings.Repeat("a", 64)} {
		if _, err := mysql.NewAllocator(db, mysql.InDatabase(name), nil); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// elsewhere opens a pool whose default database is another one than the
// test's, with a table of the same name that holds another record.
func elsewhere(t *testing.T, db *sql.DB) *sql.DB {
	t.Helper()
	other := os.Getenv("RESEAL_TEST_DATABASE") + "_other"
	exec(t, db, "CREATE DATABASE "+other)
	t.Cleanup(func() { _, _ = db.Exec("DROP DATABASE " + other) })
	cfg, err := driver.ParseDSN(os.Getenv("RESEAL_TEST_MYSQL_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.DBName = other
	pool, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	for _, statement := range mysql.Schema {
		exec(t, pool, statement)
	}
	exec(t, pool, "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 10)")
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
	addKey(t, db, "k", 10)
	exec(t, db, "INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	pool := elsewhere(t, db)
	ctx := context.Background()

	a, err := mysql.NewAllocator(pool, mysql.InDatabase(name))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := a.Allocate(ctx, "k", 10, 4); err != nil || n != 4 {
		t.Fatalf("got %d, %v", n, err)
	}
	if got := allocated(t, db, "k"); got != 4 {
		t.Fatalf("the named database records %d, want 4", got)
	}
	if got := allocated(t, pool, "k"); got != 0 {
		t.Fatalf("the default database records %d, want 0", got)
	}

	keys, err := mysql.NewKeyStore(pool, mysql.InDatabase(name))
	if err != nil {
		t.Fatal(err)
	}
	if states, err := keys.Load(ctx, []string{"pii"}); err != nil || len(states) != 1 {
		t.Fatalf("got %v, %v", states, err)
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
// also when the statement names the database. Nothing is granted from it,
// read from it or stored in it.
func TestTemporaryTablesAreRefused(t *testing.T) {
	db := openKeyDB(t)
	for _, statement := range mysql.WrappedKeySchema {
		exec(t, db, statement)
	}
	addKey(t, db, "k", 10)
	exec(t, db, "INSERT INTO encryption_key_sets (key_name) VALUES ('pii')")
	name := os.Getenv("RESEAL_TEST_DATABASE")
	ctx := context.Background()

	for _, opts := range [][]mysql.Option{nil, {mysql.InDatabase(name)}} {
		// One connection, so that every call meets the temporary tables.
		pool := connect(t, nil)
		pool.SetMaxOpenConns(1)
		a, err := mysql.NewAllocator(pool, opts...)
		if err != nil {
			t.Fatal(err)
		}
		keys, err := mysql.NewKeyStore(pool, opts...)
		if err != nil {
			t.Fatal(err)
		}
		wrapped, err := mysql.NewWrappedKeyStore(pool, opts...)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := a.Allocate(ctx, "k", 10, 1); err != nil || n != 1 {
			t.Fatalf("before: got %d, %v", n, err)
		}
		before := allocated(t, db, "k")

		exec(t, pool, "CREATE TEMPORARY TABLE encryption_key_usage (key_id VARBINARY(255) PRIMARY KEY, allocated BIGINT NOT NULL DEFAULT 0, max_encryptions BIGINT NOT NULL, enabled TINYINT NOT NULL DEFAULT 1) ENGINE=InnoDB")
		exec(t, pool, "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 10)")
		if n, err := a.Allocate(ctx, "k", 10, 5); !errors.Is(err, mysql.ErrUnusableTable) || n != 0 {
			t.Fatalf("usage record: got %d, %v, want ErrUnusableTable", n, err)
		}
		exec(t, pool, "DROP TEMPORARY TABLE encryption_key_usage")
		if got := allocated(t, db, "k"); got != before {
			t.Fatalf("recorded %d, want %d", got, before)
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

// A view and a table of an engine without transactions are no usage
// record either.
func TestViewsAndOtherEnginesAreRefused(t *testing.T) {
	db := openDB(t)
	addKey(t, db, "k", 10)
	other := os.Getenv("RESEAL_TEST_DATABASE") + "_v"
	exec(t, db, "CREATE DATABASE "+other)
	t.Cleanup(func() { _, _ = db.Exec("DROP DATABASE " + other) })
	exec(t, db, "CREATE VIEW "+other+".encryption_key_usage AS SELECT * FROM encryption_key_usage")
	a, err := mysql.NewAllocator(db, mysql.InDatabase(other))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := a.Allocate(context.Background(), "k", 10, 1); !errors.Is(err, mysql.ErrUnusableTable) || n != 0 {
		t.Fatalf("view: got %d, %v, want ErrUnusableTable", n, err)
	}
	exec(t, db, "DROP VIEW "+other+".encryption_key_usage")
	exec(t, db, "CREATE TABLE "+other+".encryption_key_usage (key_id VARBINARY(255) PRIMARY KEY, allocated BIGINT NOT NULL DEFAULT 0, max_encryptions BIGINT NOT NULL, enabled TINYINT NOT NULL DEFAULT 1) ENGINE=MyISAM")
	exec(t, db, "INSERT INTO "+other+".encryption_key_usage (key_id, max_encryptions) VALUES ('k', 10)")
	if n, err := a.Allocate(context.Background(), "k", 10, 1); !errors.Is(err, mysql.ErrUnusableTable) || n != 0 {
		t.Fatalf("MyISAM: got %d, %v, want ErrUnusableTable", n, err)
	}
	if got := allocated(t, db, "k"); got != 0 {
		t.Fatalf("recorded %d, want 0", got)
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
		d := &ledgerDriver{limit: 10, enabled: 1, ddl: ddl}
		a := ledgerAllocator(t, d)
		if n, err := a.Allocate(context.Background(), "k", 10, 1); !errors.Is(err, mysql.ErrUnusableTable) || n != 0 {
			t.Errorf("%s: got %d, %v, want ErrUnusableTable", name, n, err)
		}
		if d.selects != 0 || d.updates != 0 || d.commits != 0 {
			t.Errorf("%s: %d selects, %d updates, %d commits, want none", name, d.selects, d.updates, d.commits)
		}
	}
}

// The limit of a usage record is the one the key was created with.
func TestLimitOfARecordCannotChange(t *testing.T) {
	db := openDB(t)
	addKey(t, db, "k", 10)
	for name, stmt := range map[string]string{
		"raise":           "UPDATE encryption_key_usage SET max_encryptions = 11 WHERE key_id = 'k'",
		"raise to 2^32":   "UPDATE encryption_key_usage SET max_encryptions = 4294967296 WHERE key_id = 'k'",
		"lower":           "UPDATE encryption_key_usage SET max_encryptions = 9 WHERE key_id = 'k'",
		"raise all":       "UPDATE encryption_key_usage SET max_encryptions = max_encryptions + 1",
		"with allocated":  "UPDATE encryption_key_usage SET max_encryptions = 20, allocated = 5 WHERE key_id = 'k'",
		"upsert":          "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 20) ON DUPLICATE KEY UPDATE max_encryptions = 20",
		"replace":         "REPLACE INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 20)",
		"insert a second": "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 20)",
	} {
		if _, err := db.Exec(stmt); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var limit int64
	if err := db.QueryRow("SELECT max_encryptions FROM encryption_key_usage WHERE key_id = 'k'").Scan(&limit); err != nil || limit != 10 {
		t.Fatalf("limit %d, %v, want 10", limit, err)
	}
	// The same value is no change.
	exec(t, db, "UPDATE encryption_key_usage SET max_encryptions = 10, enabled = 0 WHERE key_id = 'k'")
}

// account creates an account that may read and update the usage record and
// returns a pool that connects with it, and a function that grants more.
func account(t *testing.T, db *sql.DB) (pool *sql.DB, grant func(string)) {
	t.Helper()
	user := fmt.Sprintf("reseal_t_%d", time.Now().UnixNano()%1e12)
	name := os.Getenv("RESEAL_TEST_DATABASE")
	exec(t, db, "CREATE USER '"+user+"'@'%' IDENTIFIED BY 'test-only'")
	t.Cleanup(func() { _, _ = db.Exec("DROP USER '" + user + "'@'%'") })
	exec(t, db, "GRANT SELECT, UPDATE ON "+name+".encryption_key_usage TO '"+user+"'@'%'")
	cfg, err := driver.ParseDSN(os.Getenv("RESEAL_TEST_MYSQL_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.User, cfg.Passwd, cfg.DBName = user, "test-only", name
	pool, err = sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	return pool, func(what string) {
		t.Helper()
		exec(t, db, strings.ReplaceAll(what, "ACCOUNT", "'"+user+"'@'%'"))
	}
}

// CheckAccount accepts the account that holds SELECT and UPDATE on the
// table, and names every privilege that removes a guard, at each level it
// can be granted at.
func TestCheckAccount(t *testing.T) {
	db := openDB(t)
	addKey(t, db, "k", 10)
	name := os.Getenv("RESEAL_TEST_DATABASE")
	ctx := context.Background()

	// The account of the tests administers the server.
	if err := newAllocator(t, db).CheckAccount(ctx); !errors.Is(err, mysql.ErrExcessPrivileges) {
		t.Fatalf("administrator: %v, want ErrExcessPrivileges", err)
	}

	pattern := strings.ReplaceAll(name, "_", "\\_")
	for what, c := range map[string]struct{ grant, want string }{
		"DROP on the table":       {"GRANT DROP ON " + name + ".encryption_key_usage TO ACCOUNT", "DROP on the table"},
		"ALTER on the table":      {"GRANT ALTER ON " + name + ".encryption_key_usage TO ACCOUNT", "ALTER on the table"},
		"TRIGGER on the table":    {"GRANT TRIGGER ON " + name + ".encryption_key_usage TO ACCOUNT", "TRIGGER on the table"},
		"DROP on the database":    {"GRANT DROP ON `" + pattern + "`.* TO ACCOUNT", "DROP on the database"},
		"TRIGGER by a pattern":    {"GRANT TRIGGER ON `reseal\\_test\\_%`.* TO ACCOUNT", "TRIGGER on the database"},
		"ALTER on every database": {"GRANT ALTER ON *.* TO ACCOUNT", "ALTER on every database"},
		"everything":              {"GRANT ALL ON *.* TO ACCOUNT", "DROP on every database"},
	} {
		pool, grant := account(t, db)
		a := newAllocator(t, pool)
		if err := a.CheckAccount(ctx); err != nil {
			t.Fatalf("%s: before the grant: %v", what, err)
		}
		// The account works as it is.
		if n, err := a.Allocate(ctx, "k", 10, 1); err != nil || n != 1 {
			t.Fatalf("%s: got %d, %v", what, n, err)
		}
		grant(c.grant)
		err := a.CheckAccount(ctx)
		if !errors.Is(err, mysql.ErrExcessPrivileges) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want ErrExcessPrivileges naming %q", what, err, c.want)
		}
	}

	// Privileges that remove no guard, and ones on other objects.
	pool, grant := account(t, db)
	grant("GRANT INSERT, DELETE ON " + name + ".encryption_key_usage TO ACCOUNT")
	grant("GRANT DROP, ALTER, TRIGGER ON mysql.* TO ACCOUNT")
	grant("GRANT CREATE TEMPORARY TABLES ON " + name + ".* TO ACCOUNT")
	if err := newAllocator(t, pool).CheckAccount(ctx); err != nil {
		t.Fatalf("harmless grants: %v", err)
	}

	// The database InDatabase names is the one that is checked.
	other := elsewhere(t, db)
	_ = other
	pool, grant = account(t, db)
	grant("GRANT SELECT, UPDATE, DROP ON " + name + "_other.encryption_key_usage TO ACCOUNT")
	if err := newAllocator(t, pool).CheckAccount(ctx); err != nil {
		t.Fatalf("default database: %v", err)
	}
	a, err := mysql.NewAllocator(pool, mysql.InDatabase(name+"_other"))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.CheckAccount(ctx); !errors.Is(err, mysql.ErrExcessPrivileges) {
		t.Fatalf("named database: %v, want ErrExcessPrivileges", err)
	}
}

// The privileges of a role are not read, so an active role is refused.
func TestCheckAccountRefusesAnActiveRole(t *testing.T) {
	db := openDB(t)
	pool, grant := account(t, db)
	pool.SetMaxOpenConns(1)
	role := fmt.Sprintf("reseal_r_%d", time.Now().UnixNano()%1e12)
	exec(t, db, "CREATE ROLE '"+role+"'")
	t.Cleanup(func() { _, _ = db.Exec("DROP ROLE '" + role + "'") })
	exec(t, db, "GRANT DROP ON *.* TO '"+role+"'")
	grant("GRANT '" + role + "' TO ACCOUNT")
	a := newAllocator(t, pool)
	if err := a.CheckAccount(context.Background()); err != nil {
		t.Fatalf("a role that is not active: %v", err)
	}
	exec(t, pool, "SET ROLE '"+role+"'")
	if err := a.CheckAccount(context.Background()); !errors.Is(err, mysql.ErrExcessPrivileges) {
		t.Fatalf("active role: %v, want ErrExcessPrivileges", err)
	}
}

// Without a default database and without InDatabase there is no table to
// check.
func TestCheckAccountNeedsADatabase(t *testing.T) {
	db := openDB(t)
	cfg, err := driver.ParseDSN(os.Getenv("RESEAL_TEST_MYSQL_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.DBName = ""
	pool, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close() }()
	_ = db
	if err := newAllocator(t, pool).CheckAccount(context.Background()); !errors.Is(err, mysql.ErrInvalidArgument) {
		t.Fatalf("got %v, want ErrInvalidArgument", err)
	}
}
