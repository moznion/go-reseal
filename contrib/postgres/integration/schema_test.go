package integration_test

import (
	"context"
	"database/sql"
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
	for _, ddl := range []string{postgres.KeySetSchema, postgres.WrappedKeySchema} {
		exec(t, db, ddl)
	}
	exec(t, db, addSet, "pii")
	exec(t, db, addVersion, "pii", 1, "k", "current", expiry)
	// From here on the connection resolves the bare names elsewhere.
	exec(t, db, "SET search_path = pg_catalog")

	in := postgres.InSchema(schema)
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

	// Temporary tables of the same names, with rows of their own.
	for _, table := range []string{"encryption_key_sets", "encryption_key_versions", "encryption_wrapped_keys"} {
		exec(t, db, "CREATE TEMPORARY TABLE "+table+" (LIKE "+quoted+"."+table+" INCLUDING DEFAULTS)")
	}
	exec(t, db, "INSERT INTO pg_temp.encryption_key_sets (key_name, revision) VALUES ('pii', 99)")
	use("temporary tables")
	if states, err := keys.Load(ctx, []string{"pii"}); err != nil || len(states) != 1 || states[0].Revision != 2 {
		t.Fatalf("the revision of the temporary table was read: %+v, %v", states, err)
	}
	var temporary int
	if err := db.QueryRow("SELECT count(*) FROM pg_temp.encryption_wrapped_keys").Scan(&temporary); err != nil || temporary != 0 {
		t.Fatalf("%d wrapped keys were written to the temporary table, %v", temporary, err)
	}

	// An unlogged table of the schema is still not the record.
	exec(t, db, "ALTER TABLE "+quoted+".encryption_key_versions SET UNLOGGED")
	if states, err := keys.Load(ctx, []string{"pii"}); err != nil || len(states) != 0 {
		t.Fatalf("an unlogged table: %+v, %v", states, err)
	}
}

// decoys creates functions and operators in the schema that match the
// arguments of the statements and the triggers at least as well as those of
// pg_catalog. Each fails when it runs.
func decoys(t *testing.T, db *sql.DB, schema, tables string) {
	t.Helper()
	body := func(name string) string {
		return " LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'decoy: " + name + "'; END $$"
	}
	for _, f := range []struct{ name, args, returns string }{
		{"format", "text, name", "text"},
		{"format", "text, name, name", "text"},
		{"pg_is_in_recovery", "", "boolean"},
		{"octet_length", "bytea", "integer"},
		{"jsonb_array_elements_text", "jsonb", "SETOF text"},
	} {
		exec(t, db, "CREATE FUNCTION "+schema+"."+f.name+"("+f.args+") RETURNS "+f.returns+body(f.name+"("+f.args+")"))
	}
	for _, a := range []struct{ name, of string }{{"bool_and", "boolean"}, {"max", "bigint"}} {
		exec(t, db, "CREATE FUNCTION "+schema+".step_"+a.name+"("+a.of+", "+a.of+") RETURNS "+a.of+body(a.name))
		exec(t, db, "CREATE AGGREGATE "+schema+"."+a.name+"("+a.of+") (SFUNC = "+schema+".step_"+a.name+", STYPE = "+a.of+")")
	}
	row := tables + ".encryption_key_versions"
	for i, o := range []struct{ name, left, right, returns string }{
		{"=", "oid", "regclass", "boolean"},
		{"=", "oid", "oid", "boolean"},
		{"=", "text", "text", "boolean"},
		{"=", "bytea", "bytea", "boolean"},
		{"=", "bigint", "bigint", "boolean"},
		{"=", `"char"`, `"char"`, "boolean"},
		{"=", row, row, "boolean"},
		{"=", "integer", "integer", "boolean"},
		{"<>", "text", "text", "boolean"},
		{"<>", "bigint", "bigint", "boolean"},
		{"<", "bigint", "bigint", "boolean"},
		{"<=", "integer", "integer", "boolean"},
		{">", "bigint", "bigint", "boolean"},
		{"+", "bigint", "integer", "bigint"},
	} {
		f := fmt.Sprintf("%s.operator_%d", schema, i)
		exec(t, db, "CREATE FUNCTION "+f+"("+o.left+", "+o.right+") RETURNS "+o.returns+body(o.left+" "+o.name+" "+o.right))
		exec(t, db, "CREATE OPERATOR "+schema+"."+o.name+" (LEFTARG = "+o.left+", RIGHTARG = "+o.right+", FUNCTION = "+f+")")
	}
}

// A function or an operator that somebody created in a schema of the
// search_path runs neither in a statement of the stores nor in a trigger,
// also when it fits the arguments better than the one of pg_catalog and when
// the search_path has its schema before pg_catalog.
func TestObjectsOfTheSearchPathDoNotRun(t *testing.T) {
	ctx := context.Background()
	db := openKeyDB(t)
	db.SetMaxOpenConns(1) // the search_path belongs to this connection
	exec(t, db, postgres.WrappedKeySchema)
	var schema string
	if err := db.QueryRow("SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	other := schema + "_decoys"
	exec(t, db, "CREATE SCHEMA "+other)
	t.Cleanup(func() { _, _ = db.Exec("DROP SCHEMA " + other + " CASCADE") })
	decoys(t, db, other, schema)

	keys, err := postgres.NewKeyStore(db, postgres.InSchema(schema))
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := postgres.NewWrappedKeyStore(db, postgres.InSchema(schema))
	if err != nil {
		t.Fatal(err)
	}
	for i, path := range []string{other, other + ", pg_catalog"} {
		exec(t, db, "SET search_path = "+path)
		if _, err := db.Exec("SELECT 'a'::pg_catalog.text = 'a'::pg_catalog.text, pg_catalog.pg_typeof(format('%s', 'a'::pg_catalog.name))"); err == nil {
			t.Fatalf("%s: the decoys do not run where they could", path)
		}
		// The administrator's side: each statement starts the triggers.
		name := fmt.Sprintf("set-%d", i)
		exec(t, db, "INSERT INTO "+schema+".encryption_key_sets (key_name) VALUES ($1)", name)
		exec(t, db, "INSERT INTO "+schema+".encryption_key_versions (key_name, version, key_id, status, expires_at) VALUES ($1, 1, 'k', 'current', $2)", name, expiry)
		const where = " WHERE key_name OPERATOR(pg_catalog.=) $1"
		exec(t, db, "UPDATE "+schema+".encryption_key_versions SET status = 'decrypt_only'"+where, name)
		exec(t, db, "UPDATE "+schema+".encryption_key_versions SET status = 'decrypt_only'"+where, name) // changes nothing
		exec(t, db, "UPDATE "+schema+".encryption_key_sets SET lease_seconds = 60"+where, name)
		states, err := keys.Load(ctx, []string{name})
		if err != nil || len(states) != 1 || states[0].Revision != 4 || len(states[0].Versions) != 1 {
			t.Fatalf("%s: Load: %+v, %v", path, states, err)
		}
		if err := wrapped.Add(ctx, name, []byte{1}); err != nil {
			t.Fatalf("%s: Add: %v", path, err)
		}
		if err := wrapped.Replace(ctx, name, []byte{1}, []byte{2}); err != nil {
			t.Fatalf("%s: Replace: %v", path, err)
		}
		if got, err := wrapped.Load(ctx, name); err != nil || string(got) != "\x02" {
			t.Fatalf("%s: Load of a wrapped key: %x, %v", path, got, err)
		}
	}
}

// A view that another role created in an earlier schema of the search_path
// does not stand in for a table of the stores. The functions it calls would
// run with the privileges of the store's role.
func TestViewsOfTheSearchPathAreNotRead(t *testing.T) {
	ctx := context.Background()
	db := openKeyDB(t)
	db.SetMaxOpenConns(1) // the search_path belongs to this connection
	exec(t, db, postgres.WrappedKeySchema)
	exec(t, db, addSet, "pii")
	schema := os.Getenv("RESEAL_TEST_SCHEMA")
	other := schema + "_views"
	exec(t, db, "CREATE SCHEMA "+other)
	t.Cleanup(func() { _, _ = db.Exec("DROP SCHEMA " + other + " CASCADE") })
	exec(t, db, "CREATE FUNCTION "+other+".run() RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'the view was read'; END $$")
	for _, table := range []string{"encryption_key_sets", "encryption_key_versions", "encryption_wrapped_keys"} {
		exec(t, db, "CREATE VIEW "+other+"."+table+" AS SELECT * FROM "+schema+"."+table+" WHERE "+other+".run()")
	}
	keys, err := postgres.NewKeyStore(db, inSchema())
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := postgres.NewWrappedKeyStore(db, inSchema())
	if err != nil {
		t.Fatal(err)
	}
	if err := wrapped.Add(ctx, "k0", []byte{1}); err != nil {
		t.Fatal(err)
	}
	exec(t, db, "SET search_path = "+other+", "+schema)
	for _, table := range []string{"encryption_key_sets", "encryption_wrapped_keys"} {
		if _, err := db.Exec("SELECT * FROM " + table); err == nil || !strings.Contains(err.Error(), "the view was read") {
			t.Fatalf("%s: the bare name does not lead to the view: %v", table, err)
		}
	}
	if states, err := keys.Load(ctx, []string{"pii"}); err != nil || len(states) != 1 {
		t.Fatalf("Load: %+v, %v", states, err)
	}
	if err := wrapped.Add(ctx, "k1", []byte{1}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := wrapped.Replace(ctx, "k1", []byte{1}, []byte{2}); err != nil {
		t.Fatalf("Replace: %v", err)
	}
	wrappedKeyIs(t, wrapped, "k1", []byte{2})
}
