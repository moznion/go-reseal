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

// as creates a role that may read and update the usage record, and returns
// a pool of one connection that acts as that role.
func as(t *testing.T, db *sql.DB) (pool *sql.DB, role string) {
	t.Helper()
	schema := os.Getenv("RESEAL_TEST_SCHEMA")
	role = fmt.Sprintf("reseal_t_%d", time.Now().UnixNano())
	exec(t, db, "CREATE ROLE "+role)
	t.Cleanup(func() {
		_, _ = db.Exec("DROP OWNED BY " + role)
		_, _ = db.Exec("DROP ROLE " + role)
	})
	exec(t, db, "GRANT USAGE ON SCHEMA "+schema+" TO "+role)
	exec(t, db, "GRANT SELECT, UPDATE ON encryption_key_usage TO "+role)
	pool = connect(t, os.Getenv("RESEAL_TEST_POSTGRES_DSN"), schema)
	pool.SetMaxOpenConns(1)
	exec(t, pool, "SET ROLE "+role)
	return pool, role
}

// CheckAccount accepts the role that holds SELECT and UPDATE on the table,
// and names what lets a role remove a guard.
func TestCheckAccount(t *testing.T) {
	db := openDB(t)
	addKey(t, db, "k", 10)
	ctx := context.Background()

	// The role of the tests is a superuser and owns the table.
	err := newAllocator(t, db).CheckAccount(ctx)
	if !errors.Is(err, postgres.ErrExcessPrivileges) || !strings.Contains(err.Error(), "is a superuser, owns the table, owns a function of the triggers") {
		t.Fatalf("superuser: %v", err)
	}

	for what, c := range map[string]struct{ grant, want string }{
		"TRIGGER on the table":    {"GRANT TRIGGER ON encryption_key_usage TO ACCOUNT", "it holds the TRIGGER privilege on the table"},
		"owner of the table":      {"ALTER TABLE encryption_key_usage OWNER TO ACCOUNT", "it owns the table"},
		"owner of a function":     {"ALTER FUNCTION reseal_guard_key_usage() OWNER TO ACCOUNT", "it owns a function of the triggers"},
		"owner of the other one":  {"ALTER FUNCTION reseal_refuse_key_usage_truncate() OWNER TO ACCOUNT", "it owns a function of the triggers"},
		"superuser":               {"ALTER ROLE ACCOUNT SUPERUSER", "it is a superuser"},
		"member of the owner":     {"GRANT OWNER TO ACCOUNT", "owns the table"},
		"all privileges on table": {"GRANT ALL ON encryption_key_usage TO ACCOUNT", "it holds the TRIGGER privilege on the table"},
	} {
		t.Run(what, func(t *testing.T) {
			db := openDB(t)
			addKey(t, db, "k", 10)
			pool, role := as(t, db)
			a := newAllocator(t, pool)
			if err := a.CheckAccount(ctx); err != nil {
				t.Fatalf("before: %v", err)
			}
			// The role works as it is.
			if n, err := a.Allocate(ctx, "k", 10, 1); err != nil || n != 1 {
				t.Fatalf("got %d, %v", n, err)
			}
			if strings.Contains(c.grant, " OWNER TO ") {
				// The new owner of an object must be able to create it.
				exec(t, db, "GRANT CREATE ON SCHEMA "+os.Getenv("RESEAL_TEST_SCHEMA")+" TO "+role)
			}
			var owner string
			if err := db.QueryRow("SELECT current_user").Scan(&owner); err != nil {
				t.Fatal(err)
			}
			exec(t, db, strings.NewReplacer("ACCOUNT", role, "GRANT OWNER", "GRANT "+owner).Replace(c.grant))
			if strings.HasSuffix(c.grant, "SUPERUSER") {
				// The setting follows the role when it is set again.
				exec(t, pool, "SET ROLE "+role)
				t.Cleanup(func() { _, _ = db.Exec("ALTER ROLE " + role + " NOSUPERUSER") })
			}
			err := a.CheckAccount(ctx)
			if !errors.Is(err, postgres.ErrExcessPrivileges) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%v, want ErrExcessPrivileges with %q", err, c.want)
			}
		})
	}

	// Privileges that remove no guard.
	pool, role := as(t, db)
	exec(t, db, "GRANT INSERT, DELETE, TRUNCATE ON encryption_key_usage TO "+role)
	if err := newAllocator(t, pool).CheckAccount(ctx); err != nil {
		t.Fatalf("harmless grants: %v", err)
	}
}

// CheckAccount reports guards that are missing, disabled or do not fire on
// the connection.
func TestCheckAccountFindsMissingGuards(t *testing.T) {
	ctx := context.Background()
	for what, statement := range map[string]string{
		"guard disabled":      "ALTER TABLE encryption_key_usage DISABLE TRIGGER encryption_key_usage_guard",
		"truncate disabled":   "ALTER TABLE encryption_key_usage DISABLE TRIGGER encryption_key_usage_no_truncate",
		"all disabled":        "ALTER TABLE encryption_key_usage DISABLE TRIGGER USER",
		"guard dropped":       "DROP TRIGGER encryption_key_usage_guard ON encryption_key_usage",
		"truncate dropped":    "DROP TRIGGER encryption_key_usage_no_truncate ON encryption_key_usage",
		"fires on a replica":  "ALTER TABLE encryption_key_usage ENABLE REPLICA TRIGGER encryption_key_usage_guard",
		"guard under another": "ALTER TRIGGER encryption_key_usage_guard ON encryption_key_usage RENAME TO other",
	} {
		t.Run(what, func(t *testing.T) {
			db := openDB(t)
			pool, _ := as(t, db)
			a := newAllocator(t, pool)
			if err := a.CheckAccount(ctx); err != nil {
				t.Fatalf("before: %v", err)
			}
			exec(t, db, statement)
			if err := a.CheckAccount(ctx); !errors.Is(err, postgres.ErrUnguarded) {
				t.Fatalf("%v, want ErrUnguarded", err)
			}
		})
	}

	// Triggers do not fire on a connection that acts as a replica.
	db := openDB(t)
	pool := connect(t, os.Getenv("RESEAL_TEST_POSTGRES_DSN"), os.Getenv("RESEAL_TEST_SCHEMA"))
	pool.SetMaxOpenConns(1)
	exec(t, pool, "SET session_replication_role = replica")
	if err := newAllocator(t, pool).CheckAccount(ctx); !errors.Is(err, postgres.ErrUnguarded) {
		t.Fatalf("replica: %v, want ErrUnguarded", err)
	}
	_ = db

	// No table at all.
	empty := connect(t, os.Getenv("RESEAL_TEST_POSTGRES_DSN"), "pg_catalog")
	if err := newAllocator(t, empty).CheckAccount(ctx); err == nil {
		t.Fatal("no table: accepted")
	}
}

// With InSchema the table of the named schema is checked.
func TestCheckAccountInSchema(t *testing.T) {
	db := openDB(t)
	pool, role := as(t, db)
	exec(t, pool, "SET search_path = pg_catalog")
	a, err := postgres.NewAllocator(pool, postgres.InSchema(os.Getenv("RESEAL_TEST_SCHEMA")))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.CheckAccount(context.Background()); err != nil {
		t.Fatal(err)
	}
	exec(t, db, "GRANT TRIGGER ON encryption_key_usage TO "+role)
	if err := a.CheckAccount(context.Background()); !errors.Is(err, postgres.ErrExcessPrivileges) {
		t.Fatalf("%v, want ErrExcessPrivileges", err)
	}
}
