package integration_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/moznion/go-reseal/contrib/postgres"
)

// openDB connects to the PostgreSQL named by RESEAL_TEST_POSTGRES_DSN and
// creates the table in a schema of its own. Without the variable the test is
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
	if _, err := db.Exec(postgres.Schema); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RESEAL_TEST_SCHEMA", schema)
	return db
}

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

func addKey(t *testing.T, db *sql.DB, keyID string, limit int64) {
	t.Helper()
	if _, err := db.Exec("INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ($1, $2)", keyID, limit); err != nil {
		t.Fatal(err)
	}
}

func allocated(t *testing.T, db *sql.DB, keyID string) int64 {
	t.Helper()
	var n int64
	if err := db.QueryRow("SELECT allocated FROM encryption_key_usage WHERE key_id = $1", keyID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func newAllocator(t *testing.T, db *sql.DB) *postgres.Allocator {
	t.Helper()
	a, err := postgres.NewAllocator(db)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestArgumentsAreValidatedWithoutDatabase(t *testing.T) {
	if a, err := postgres.NewAllocator(nil); !errors.Is(err, postgres.ErrInvalidArgument) || a != nil {
		t.Fatalf("got %v", err)
	}
	db, err := sql.Open("pgx", "postgres://invalid.invalid:1/none")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	a, err := postgres.NewAllocator(db)
	if err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func() (uint64, error){
		"empty key":       func() (uint64, error) { return a.Allocate(context.Background(), "", 10, 1) },
		"limit 0":         func() (uint64, error) { return a.Allocate(context.Background(), "k", 0, 1) },
		"limit over 2^32": func() (uint64, error) { return a.Allocate(context.Background(), "k", 1<<32+1, 1) },
		"size 0":          func() (uint64, error) { return a.Allocate(context.Background(), "k", 10, 0) },
		"size too large":  func() (uint64, error) { return a.Allocate(context.Background(), "k", 10, math.MaxInt64+1) },
	} {
		if n, err := call(); !errors.Is(err, postgres.ErrInvalidArgument) || n != 0 {
			t.Errorf("%s: got %d, %v", name, n, err)
		}
	}
}

// Eight connections request 10 slots each of a key limited to 23. The grants
// are 10, 10 and 3; every other request gets nothing, now and later.
func TestLimitIsSharedByConcurrentConnections(t *testing.T) {
	db := openDB(t)
	db.SetMaxOpenConns(8)
	addKey(t, db, "k", 23)
	a := newAllocator(t, db)

	const workers = 8
	start := make(chan struct{})
	grants := make(chan uint64, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			n, err := a.Allocate(context.Background(), "k", 23, 10)
			if err != nil {
				if !errors.Is(err, postgres.ErrNotGranted) || n != 0 {
					t.Errorf("unexpected result: %d, %v", n, err)
				}
				return
			}
			grants <- n
		}()
	}
	close(start)
	wg.Wait()
	close(grants)
	var got []int
	for n := range grants {
		got = append(got, int(n))
	}
	sort.Sort(sort.Reverse(sort.IntSlice(got)))
	if fmt.Sprint(got) != "[10 10 3]" {
		t.Fatalf("grants %v, want [10 10 3]", got)
	}
	if allocated(t, db, "k") != 23 {
		t.Fatalf("allocated %d, want 23", allocated(t, db, "k"))
	}
	if n, err := a.Allocate(context.Background(), "k", 23, 1); !errors.Is(err, postgres.ErrNotGranted) || n != 0 {
		t.Fatalf("got %d, %v after exhaustion", n, err)
	}
}

// Many writers allocate until the key is exhausted. The grants add up to the
// limit exactly.
func TestGrantsNeverExceedTheLimit(t *testing.T) {
	db := openDB(t)
	db.SetMaxOpenConns(8)
	addKey(t, db, "k", 1000)
	a := newAllocator(t, db)
	var mu sync.Mutex
	total := uint64(0)
	var wg sync.WaitGroup
	for w := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				n, err := a.Allocate(context.Background(), "k", 1000, uint64(w%7+1))
				if err != nil {
					if !errors.Is(err, postgres.ErrNotGranted) {
						t.Errorf("unexpected error: %v", err)
					}
					return
				}
				mu.Lock()
				total += n
				over := total > 1000
				mu.Unlock()
				if over {
					t.Error("granted more than the limit")
					return
				}
			}
		}()
	}
	wg.Wait()
	if total != 1000 || allocated(t, db, "k") != 1000 {
		t.Fatalf("granted %d, recorded %d, want 1000", total, allocated(t, db, "k"))
	}
}

func TestUnknownAndDisabledKeys(t *testing.T) {
	db := openDB(t)
	addKey(t, db, "k", 100)
	addKey(t, db, "other", 100)
	a := newAllocator(t, db)
	ctx := context.Background()

	if n, err := a.Allocate(ctx, "missing", 100, 10); !errors.Is(err, postgres.ErrNotGranted) || n != 0 {
		t.Fatalf("unknown key: %d, %v", n, err)
	}
	// Key IDs are compared exactly.
	if n, err := a.Allocate(ctx, "K", 100, 10); !errors.Is(err, postgres.ErrNotGranted) || n != 0 {
		t.Fatalf("other case: %d, %v", n, err)
	}
	if n, err := a.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
	if _, err := db.Exec("UPDATE encryption_key_usage SET enabled = false WHERE key_id = 'k'"); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Allocate(ctx, "k", 100, 10); !errors.Is(err, postgres.ErrNotGranted) || n != 0 {
		t.Fatalf("disabled key: %d, %v", n, err)
	}
	if allocated(t, db, "k") != 10 || allocated(t, db, "other") != 0 {
		t.Fatal("a refused request changed the record")
	}
	// Disabling one key does not affect another.
	if n, err := a.Allocate(ctx, "other", 100, 200); err != nil || n != 100 {
		t.Fatalf("got %d, %v, want the 100 that are left", n, err)
	}
}

// The declared limit must be the recorded one. A lower or a higher one is
// refused from the very first request and changes nothing.
func TestDeclaredLimitMustMatchTheRecord(t *testing.T) {
	db := openDB(t)
	addKey(t, db, "k", 100)
	a := newAllocator(t, db)
	ctx := context.Background()
	for _, declared := range []uint64{1, 4, 99, 101, 1 << 32} {
		if n, err := a.Allocate(ctx, "k", declared, 10); !errors.Is(err, postgres.ErrNotGranted) || n != 0 {
			t.Fatalf("declared %d: got %d, %v", declared, n, err)
		}
		if allocated(t, db, "k") != 0 {
			t.Fatalf("declared %d: allocated %d, want 0", declared, allocated(t, db, "k"))
		}
	}
	if n, err := a.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
	// Also after slots were granted. The recorded limit cannot be changed
	// to match another declaration.
	if n, err := a.Allocate(ctx, "k", 4, 10); !errors.Is(err, postgres.ErrNotGranted) || n != 0 {
		t.Fatalf("got %d, %v", n, err)
	}
	refused(t, db, "lower the limit", "UPDATE encryption_key_usage SET max_encryptions = 50 WHERE key_id = 'k'")
	refused(t, db, "raise the limit", "UPDATE encryption_key_usage SET max_encryptions = 101 WHERE key_id = 'k'")
	if n, err := a.Allocate(ctx, "k", 100, 100); err != nil || n != 90 {
		t.Fatalf("got %d, %v, want the 90 that are left", n, err)
	}
	if allocated(t, db, "k") != 100 {
		t.Fatalf("allocated %d, want 100", allocated(t, db, "k"))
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
		"upsert":          "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 20) ON CONFLICT (key_id) DO UPDATE SET max_encryptions = 20",
		"insert a second": "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 20)",
	} {
		refused(t, db, name, stmt)
	}
	var limit int64
	if err := db.QueryRow("SELECT max_encryptions FROM encryption_key_usage WHERE key_id = 'k'").Scan(&limit); err != nil || limit != 10 {
		t.Fatalf("limit %d, %v, want 10", limit, err)
	}
	// The same value is no change.
	exec(t, db, "UPDATE encryption_key_usage SET max_encryptions = 10, enabled = false WHERE key_id = 'k'")
}

// While another transaction holds the row, a request waits. When its context
// ends first it reports an error and records nothing.
func TestLockContentionRecordsNothingOnTimeout(t *testing.T) {
	db := openDB(t)
	addKey(t, db, "k", 100)
	a := newAllocator(t, db)

	holder, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	// Releases the lock also when an assertion below fails; otherwise the
	// cleanup's DROP SCHEMA would wait for it.
	defer func() { _ = holder.Rollback() }()
	if _, err := holder.Exec("SELECT 1 FROM encryption_key_usage WHERE key_id = 'k' FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	n, err := a.Allocate(ctx, "k", 100, 10)
	if err == nil || n != 0 || errors.Is(err, postgres.ErrNotGranted) {
		t.Fatalf("got %d, %v, want a timeout", n, err)
	}
	if err := holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	if allocated(t, db, "k") != 0 {
		t.Fatalf("allocated %d after a timed-out request, want 0", allocated(t, db, "k"))
	}
	if n, err := a.Allocate(context.Background(), "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
}

func TestEndedContextRecordsNothing(t *testing.T) {
	db := openDB(t)
	addKey(t, db, "k", 100)
	a := newAllocator(t, db)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if n, err := a.Allocate(ctx, "k", 100, 10); err == nil || n != 0 {
		t.Fatalf("got %d, %v", n, err)
	}
	if allocated(t, db, "k") != 0 {
		t.Fatal("an ended context recorded slots")
	}
}

// The record survives the connection pool: a new pool, as after a restart,
// continues from what was committed.
func TestRecordSurvivesReconnect(t *testing.T) {
	db := openDB(t)
	addKey(t, db, "k", 25)
	if n, err := newAllocator(t, db).Allocate(context.Background(), "k", 25, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
	again := connect(t, os.Getenv("RESEAL_TEST_POSTGRES_DSN"), os.Getenv("RESEAL_TEST_SCHEMA"))
	a := newAllocator(t, again)
	var got []uint64
	for len(got) < 10 {
		n, err := a.Allocate(context.Background(), "k", 25, 10)
		if err != nil {
			break
		}
		got = append(got, n)
	}
	if fmt.Sprint(got) != "[10 5]" || allocated(t, again, "k") != 25 {
		t.Fatalf("grants %v, recorded %d", got, allocated(t, again, "k"))
	}
}

// The table itself refuses a record outside its limit.
func TestSchemaConstraints(t *testing.T) {
	db := openDB(t)
	addKey(t, db, "k", 10)
	for name, stmt := range map[string]string{
		"allocated above the limit": "UPDATE encryption_key_usage SET allocated = 11 WHERE key_id = 'k'",
		"negative allocated":        "UPDATE encryption_key_usage SET allocated = -1 WHERE key_id = 'k'",
		"limit 0":                   "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('zero', 0)",
		"limit above 2^32":          "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('big', 4294967297)",
		"duplicate key":             "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 5)",
	} {
		if _, err := db.Exec(stmt); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := db.Exec("INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('max', 4294967296)"); err != nil {
		t.Fatal(err)
	}
	if n, err := newAllocator(t, db).Allocate(context.Background(), "max", 1<<32, math.MaxInt64); err != nil || n != 1<<32 {
		t.Fatalf("got %d, %v, want 2^32", n, err)
	}
}

// The triggers refuse every statement that would let the record of a real
// key go back, and leave the statements of the Allocator and the
// administrator alone.
func TestRecordNeverGoesBack(t *testing.T) {
	db := openDB(t)
	a := newAllocator(t, db)
	addKey(t, db, "k", 10)
	if n, err := a.Allocate(context.Background(), "k", 10, 7); err != nil || n != 7 {
		t.Fatalf("got %d, %v", n, err)
	}
	for name, stmt := range map[string]string{
		"lower allocated":      "UPDATE encryption_key_usage SET allocated = 0 WHERE key_id = 'k'",
		"lower by one":         "UPDATE encryption_key_usage SET allocated = allocated - 1 WHERE key_id = 'k'",
		"rename":               "UPDATE encryption_key_usage SET key_id = 'k2' WHERE key_id = 'k'",
		"delete":               "DELETE FROM encryption_key_usage WHERE key_id = 'k'",
		"delete all":           "DELETE FROM encryption_key_usage",
		"truncate":             "TRUNCATE encryption_key_usage",
		"upsert":               "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 10) ON CONFLICT (key_id) DO UPDATE SET allocated = 0",
		"limit below the used": "UPDATE encryption_key_usage SET max_encryptions = 6 WHERE key_id = 'k'",
	} {
		if _, err := db.Exec(stmt); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if got := allocated(t, db, "k"); got != 7 {
		t.Fatalf("recorded %d, want 7", got)
	}
	// What the administrator and the Allocator do still works.
	for _, stmt := range []string{
		"UPDATE encryption_key_usage SET enabled = false WHERE key_id = 'k'",
		"UPDATE encryption_key_usage SET enabled = true WHERE key_id = 'k'",
		"UPDATE encryption_key_usage SET allocated = 8 WHERE key_id = 'k'",
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if n, err := a.Allocate(context.Background(), "k", 10, 7); err != nil || n != 2 {
		t.Fatalf("got %d, %v, want the 2 that are left", n, err)
	}
}

// A temporary table comes before every schema of the search_path, and an
// unlogged table loses its rows in a crash. Neither stands in for the
// record: the Allocator grants nothing from them.
func TestOnlyAPermanentTableIsTheRecord(t *testing.T) {
	db := openDB(t)
	db.SetMaxOpenConns(1) // the temporary table belongs to this connection
	a := newAllocator(t, db)
	addKey(t, db, "k", 10)
	if _, err := db.Exec("CREATE TEMPORARY TABLE encryption_key_usage (LIKE encryption_key_usage INCLUDING ALL)"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 10)"); err != nil {
		t.Fatal(err)
	}
	n, err := a.Allocate(context.Background(), "k", 10, 5)
	if n != 0 || !errors.Is(err, postgres.ErrNotGranted) {
		t.Fatalf("with a temporary table: got %d, %v, want ErrNotGranted", n, err)
	}
	if _, err := db.Exec("DROP TABLE pg_temp.encryption_key_usage"); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Allocate(context.Background(), "k", 10, 5); err != nil || n != 5 {
		t.Fatalf("without it: got %d, %v", n, err)
	}

	if _, err := db.Exec("ALTER TABLE encryption_key_usage SET UNLOGGED"); err != nil {
		t.Fatal(err)
	}
	n, err = a.Allocate(context.Background(), "k", 10, 5)
	if n != 0 || !errors.Is(err, postgres.ErrNotGranted) || allocated(t, db, "k") != 5 {
		t.Fatalf("with an unlogged table: got %d, %v, recorded %d", n, err, allocated(t, db, "k"))
	}
}

// The commit of an allocation waits for the disk whatever the session sets:
// a weaker synchronous_commit is replaced for the transaction, a stronger
// one is kept, and the session's own setting is as before afterwards.
func TestAllocationCommitsSynchronously(t *testing.T) {
	admin := openDB(t)
	addKey(t, admin, "k", 100)
	// The trigger notes the setting the allocating transaction runs with.
	for _, statement := range []string{
		"CREATE TABLE seen_setting (value text NOT NULL)",
		`CREATE FUNCTION note_setting() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO seen_setting VALUES (current_setting('synchronous_commit'));
    RETURN NULL;
END
$$`,
		"CREATE TRIGGER note_setting AFTER UPDATE ON encryption_key_usage FOR EACH ROW EXECUTE FUNCTION note_setting()",
	} {
		if _, err := admin.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	for session, want := range map[string]string{"off": "on", "local": "on", "remote_write": "on", "on": "on", "remote_apply": "remote_apply"} {
		db := connect(t, os.Getenv("RESEAL_TEST_POSTGRES_DSN"), os.Getenv("RESEAL_TEST_SCHEMA")+"&synchronous_commit="+session)
		db.SetMaxOpenConns(1)
		if _, err := admin.Exec("DELETE FROM seen_setting"); err != nil {
			t.Fatal(err)
		}
		if n, err := newAllocator(t, db).Allocate(context.Background(), "k", 100, 5); err != nil || n != 5 {
			t.Fatalf("%s: got %d, %v", session, n, err)
		}
		var during, after string
		if err := admin.QueryRow("SELECT value FROM seen_setting").Scan(&during); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow("SELECT current_setting('synchronous_commit')").Scan(&after); err != nil {
			t.Fatal(err)
		}
		if during != want || after != session {
			t.Fatalf("session %s: the allocation ran with %s, want %s; the session has %s afterwards", session, during, want, after)
		}
	}
}
