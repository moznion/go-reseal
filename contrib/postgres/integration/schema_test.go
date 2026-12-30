package integration_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/moznion/go-reseal/contrib/postgres"
)

// With InSchema the statements reach the tables of the named schema from a
// connection whose search_path does not contain it, and a temporary table
// of the same name on that connection does not stand in for them. The
// schema name is one that needs quoting.
func TestTablesAreNamedInTheirSchema(t *testing.T) {
	dsn := os.Getenv("RESEAL_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("RESEAL_REQUIRE_POSTGRES") != "" {
			t.Fatal("RESEAL_TEST_POSTGRES_DSN is not set")
		}
		t.Skip("RESEAL_TEST_POSTGRES_DSN is not set")
	}
	ctx := context.Background()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1) // the search_path and the temporary tables belong to this connection
	schema := fmt.Sprintf(`Reseal "Test" 表 %d`, time.Now().UnixNano())
	quoted := `"` + strings.ReplaceAll(schema, `"`, `""`) + `"`
	exec(t, db, "CREATE SCHEMA "+quoted)
	t.Cleanup(func() { _, _ = db.Exec("DROP SCHEMA " + quoted + " CASCADE") })
	exec(t, db, "SET search_path = "+quoted)
	for _, ddl := range []string{postgres.Schema, postgres.KeySetSchema, postgres.WrappedKeySchema} {
		exec(t, db, ddl)
	}
	exec(t, db, "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 10)")
	exec(t, db, addSet, "pii")
	exec(t, db, addVersion, "pii", 1, "k", true, true, expiry, 10)
	// From here on the connection resolves the bare names elsewhere.
	exec(t, db, "SET search_path = pg_catalog")

	in := postgres.InSchema(schema)
	a, err := postgres.NewAllocator(db, in)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := postgres.NewKeyStore(db, in)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := postgres.NewWrappedKeyStore(db, in)
	if err != nil {
		t.Fatal(err)
	}
	use := func(when string) {
		t.Helper()
		if n, err := a.Allocate(ctx, "k", 10, 2); err != nil || n != 2 {
			t.Fatalf("%s: Allocate: %d, %v", when, n, err)
		}
		if states, err := keys.Load(ctx, []string{"pii"}); err != nil || len(states) != 1 || len(states[0].Versions) != 1 {
			t.Fatalf("%s: Load: %+v, %v", when, states, err)
		}
		id := "k-" + when
		if err := wrapped.Add(ctx, id, []byte{1}); err != nil {
			t.Fatalf("%s: Add: %v", when, err)
		}
		if err := wrapped.Replace(ctx, id, []byte{1}, []byte{2}); err != nil {
			t.Fatalf("%s: Replace: %v", when, err)
		}
		if got, err := wrapped.Load(ctx, id); err != nil || string(got) != "\x02" {
			t.Fatalf("%s: Load of a wrapped key: %x, %v", when, got, err)
		}
	}
	use("another search_path")

	// Without the option the same connection finds no table.
	plain, err := postgres.NewAllocator(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.Allocate(ctx, "k", 10, 2); err == nil || errors.Is(err, postgres.ErrNotGranted) {
		t.Fatalf("without the option: %v, want the error of a missing table", err)
	}

	// Temporary tables of the same names, with rows of their own.
	for _, table := range []string{"encryption_key_usage", "encryption_key_sets", "encryption_key_versions", "encryption_wrapped_keys"} {
		exec(t, db, "CREATE TEMPORARY TABLE "+table+" (LIKE "+quoted+"."+table+" INCLUDING DEFAULTS)")
	}
	exec(t, db, "INSERT INTO pg_temp.encryption_key_usage (key_id, max_encryptions) VALUES ('k', 10)")
	use("temporary tables")
	var real, temporary int64
	if err := db.QueryRow("SELECT allocated FROM " + quoted + ".encryption_key_usage WHERE key_id = 'k'").Scan(&real); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT allocated FROM pg_temp.encryption_key_usage WHERE key_id = 'k'").Scan(&temporary); err != nil {
		t.Fatal(err)
	}
	if real != 4 || temporary != 0 {
		t.Fatalf("the table of the schema records %d and the temporary one %d, want 4 and 0", real, temporary)
	}

	// An unlogged table of the schema is still not the record.
	exec(t, db, "ALTER TABLE "+quoted+".encryption_key_usage SET UNLOGGED")
	if n, err := a.Allocate(ctx, "k", 10, 2); n != 0 || !errors.Is(err, postgres.ErrNotGranted) {
		t.Fatalf("an unlogged table: %d, %v", n, err)
	}
}
