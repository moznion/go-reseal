package integration_test

import (
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/moznion/go-reseal/contrib/postgres"
)

// openDB connects to the PostgreSQL named by RESEAL_TEST_POSTGRES_DSN and
// creates a schema of its own. Without the variable the test is
// skipped, unless RESEAL_REQUIRE_POSTGRES is set (as in CI).
func openDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("RESEAL_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("RESEAL_REQUIRE_POSTGRES") != "" {
			t.Fatal("RESEAL_TEST_POSTGRES_DSN is not set")
		}
		t.Skip("RESEAL_TEST_POSTGRES_DSN is not set")
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("reseal_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP SCHEMA " + schema + " CASCADE")
		_ = admin.Close()
	})
	db := connect(t, dsn, schema)
	t.Setenv("RESEAL_TEST_SCHEMA", schema)
	return db
}

// inSchema is the option for the schema that openDB created.
func inSchema() postgres.Option { return postgres.InSchema(os.Getenv("RESEAL_TEST_SCHEMA")) }

func connect(t *testing.T, dsn, schema string) *sql.DB {
	t.Helper()
	sep := "?"
	for _, c := range dsn {
		if c == '?' {
			sep = "&"
		}
	}
	db, err := sql.Open("pgx", dsn+sep+"search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
