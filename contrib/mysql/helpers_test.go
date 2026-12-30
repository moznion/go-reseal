package mysql_test

import (
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	driver "github.com/go-sql-driver/mysql"
)

// openDB connects to the MySQL server named by RESEAL_TEST_MYSQL_DSN and
// creates a database of its own. Without the variable the test
// is skipped, unless RESEAL_REQUIRE_MYSQL is set (as in CI).
func openDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("RESEAL_TEST_MYSQL_DSN")
	if dsn == "" {
		if os.Getenv("RESEAL_REQUIRE_MYSQL") != "" {
			t.Fatal("RESEAL_TEST_MYSQL_DSN is not set")
		}
		t.Skip("RESEAL_TEST_MYSQL_DSN is not set")
	}
	admin, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("reseal_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP DATABASE " + name)
		_ = admin.Close()
	})
	t.Setenv("RESEAL_TEST_DATABASE", name)
	return connect(t, nil)
}

// connect opens a pool of its own on the test's database.
func connect(t *testing.T, params map[string]string) *sql.DB {
	t.Helper()
	cfg, err := driver.ParseDSN(os.Getenv("RESEAL_TEST_MYSQL_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.DBName = os.Getenv("RESEAL_TEST_DATABASE")
	for k, v := range params {
		if cfg.Params == nil {
			cfg.Params = map[string]string{}
		}
		cfg.Params[k] = v
	}
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
