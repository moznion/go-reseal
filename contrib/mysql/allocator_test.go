package mysql_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	driver "github.com/go-sql-driver/mysql"

	"github.com/moznion/go-reseal/contrib/mysql"
)

// openDB connects to the MySQL server named by RESEAL_TEST_MYSQL_DSN and
// creates the table in a database of its own. Without the variable the test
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
	db := connect(t, nil)
	for _, statement := range mysql.Schema {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	return db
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

func addKey(t *testing.T, db *sql.DB, keyID string, limit int64) {
	t.Helper()
	if _, err := db.Exec("INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES (?, ?)", []byte(keyID), limit); err != nil {
		t.Fatal(err)
	}
}

func allocated(t *testing.T, db *sql.DB, keyID string) int64 {
	t.Helper()
	var n int64
	if err := db.QueryRow("SELECT allocated FROM encryption_key_usage WHERE key_id = ?", []byte(keyID)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func newAllocator(t *testing.T, db *sql.DB) *mysql.Allocator {
	t.Helper()
	a, err := mysql.NewAllocator(db)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func notGranted(t *testing.T, why string, n uint64, err error) {
	t.Helper()
	if !errors.Is(err, mysql.ErrNotGranted) || n != 0 {
		t.Fatalf("%s: got %d, %v, want ErrNotGranted", why, n, err)
	}
}

func TestArgumentsAreValidatedWithoutDatabase(t *testing.T) {
	if a, err := mysql.NewAllocator(nil); !errors.Is(err, mysql.ErrInvalidArgument) || a != nil {
		t.Fatalf("got %v", err)
	}
	connector := &countingConnector{}
	db := sql.OpenDB(connector)
	defer func() { _ = db.Close() }()
	a, err := mysql.NewAllocator(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for name, call := range map[string]func() (uint64, error){
		"empty key":       func() (uint64, error) { return a.Allocate(ctx, "", 10, 1) },
		"key of 256":      func() (uint64, error) { return a.Allocate(ctx, strings.Repeat("k", 256), 10, 1) },
		"limit 0":         func() (uint64, error) { return a.Allocate(ctx, "k", 0, 1) },
		"limit over 2^32": func() (uint64, error) { return a.Allocate(ctx, "k", 1<<32+1, 1) },
		"size 0":          func() (uint64, error) { return a.Allocate(ctx, "k", 10, 0) },
		"size too large":  func() (uint64, error) { return a.Allocate(ctx, "k", 10, math.MaxInt64+1) },
	} {
		if n, err := call(); !errors.Is(err, mysql.ErrInvalidArgument) || n != 0 {
			t.Errorf("%s: got %d, %v", name, n, err)
		}
	}
	if connector.calls != 0 {
		t.Fatal("an invalid argument reached the database")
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
				if !errors.Is(err, mysql.ErrNotGranted) || n != 0 {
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
	n, err := a.Allocate(context.Background(), "k", 23, 1)
	notGranted(t, "after exhaustion", n, err)
}

// Many writers allocate from two keys until both are exhausted. The grants
// of each key add up to its limit exactly, and no request deadlocks.
func TestGrantsNeverExceedTheLimit(t *testing.T) {
	db := openDB(t)
	db.SetMaxOpenConns(8)
	limits := map[string]uint64{"k": 1000, "other": 700}
	for id, limit := range limits {
		addKey(t, db, id, int64(limit))
	}
	a := newAllocator(t, db)
	var mu sync.Mutex
	total := map[string]uint64{}
	var wg sync.WaitGroup
	for w := range 16 {
		for id, limit := range limits {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					n, err := a.Allocate(context.Background(), id, limit, uint64(w%7+1))
					if err != nil {
						if !errors.Is(err, mysql.ErrNotGranted) {
							t.Errorf("unexpected error: %v", err)
						}
						return
					}
					mu.Lock()
					total[id] += n
					over := total[id] > limit
					mu.Unlock()
					if over {
						t.Error("granted more than the limit")
						return
					}
				}
			}()
		}
	}
	wg.Wait()
	for id, limit := range limits {
		if total[id] != limit || allocated(t, db, id) != int64(limit) {
			t.Fatalf("%s: granted %d, recorded %d, want %d", id, total[id], allocated(t, db, id), limit)
		}
	}
}

func TestUnknownAndDisabledKeys(t *testing.T) {
	db := openDB(t)
	addKey(t, db, "k", 100)
	addKey(t, db, "other", 100)
	a := newAllocator(t, db)
	ctx := context.Background()

	n, err := a.Allocate(ctx, "missing", 100, 10)
	notGranted(t, "unknown key", n, err)
	// Key IDs are compared byte by byte: no case folding, no padding.
	for _, id := range []string{"K", "k ", " k", "k\x00", "ｋ"} {
		n, err := a.Allocate(ctx, id, 100, 10)
		notGranted(t, fmt.Sprintf("%q", id), n, err)
	}
	if n, err := a.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
	if _, err := db.Exec("UPDATE encryption_key_usage SET enabled = 0 WHERE key_id = 'k'"); err != nil {
		t.Fatal(err)
	}
	n, err = a.Allocate(ctx, "k", 100, 10)
	notGranted(t, "disabled key", n, err)
	if allocated(t, db, "k") != 10 || allocated(t, db, "other") != 0 {
		t.Fatal("a refused request changed the record")
	}
	// Disabling one key does not affect another.
	if n, err := a.Allocate(ctx, "other", 100, 200); err != nil || n != 100 {
		t.Fatalf("got %d, %v, want the 100 that are left", n, err)
	}
	// Enabled again, the key continues from its record.
	if _, err := db.Exec("UPDATE encryption_key_usage SET enabled = 1 WHERE key_id = 'k'"); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Allocate(ctx, "k", 100, 200); err != nil || n != 90 {
		t.Fatalf("got %d, %v, want the 90 that are left", n, err)
	}
}

// Key IDs are bytes: IDs that a collation would treat as one are separate
// keys, and an ID of 255 bytes or of bytes that are no text is usable.
func TestKeyIDsAreBinary(t *testing.T) {
	db := openDB(t)
	a := newAllocator(t, db)
	ctx := context.Background()
	ids := []string{"key", "KEY", "kéy", "key ", strings.Repeat("x", 255), "\xff\x00\xfe"}
	for i, id := range ids {
		addKey(t, db, id, int64(10+i))
	}
	for i, id := range ids {
		if n, err := a.Allocate(ctx, id, uint64(10+i), 100); err != nil || n != uint64(10+i) {
			t.Fatalf("%q: got %d, %v", id, n, err)
		}
	}
	for i, id := range ids {
		if allocated(t, db, id) != int64(10+i) {
			t.Fatalf("%q: allocated %d", id, allocated(t, db, id))
		}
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
		n, err := a.Allocate(ctx, "k", declared, 10)
		notGranted(t, fmt.Sprintf("declared %d", declared), n, err)
		if allocated(t, db, "k") != 0 {
			t.Fatalf("declared %d: allocated %d, want 0", declared, allocated(t, db, "k"))
		}
	}
	if n, err := a.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
	// Also after slots were granted. The recorded limit cannot be changed
	// to match another declaration.
	n, err := a.Allocate(ctx, "k", 4, 10)
	notGranted(t, "declared 4 after a grant", n, err)
	for _, limit := range []int{50, 101} {
		if _, err := db.Exec(fmt.Sprintf("UPDATE encryption_key_usage SET max_encryptions = %d WHERE key_id = 'k'", limit)); err == nil {
			t.Fatalf("the limit was changed to %d", limit)
		}
	}
	if n, err := a.Allocate(ctx, "k", 100, 100); err != nil || n != 90 {
		t.Fatalf("got %d, %v, want the 90 that are left", n, err)
	}
	if allocated(t, db, "k") != 100 {
		t.Fatalf("allocated %d, want 100", allocated(t, db, "k"))
	}
}

// hold locks the row of k in a transaction of its own until release is
// called.
func hold(t *testing.T, db *sql.DB) (release func()) {
	t.Helper()
	holder, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	// Releases the lock also when an assertion fails; otherwise the
	// cleanup's DROP DATABASE would wait for it.
	t.Cleanup(func() { _ = holder.Rollback() })
	if _, err := holder.Exec("SELECT 1 FROM encryption_key_usage WHERE key_id = 'k' FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := holder.Rollback(); err != nil {
			t.Fatal(err)
		}
	}
}

// While another transaction holds the row, a request waits. When its context
// ends first it reports an error and records nothing.
func TestLockContentionRecordsNothingOnTimeout(t *testing.T) {
	db := openDB(t)
	addKey(t, db, "k", 100)
	a := newAllocator(t, db)
	release := hold(t, db)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	n, err := a.Allocate(ctx, "k", 100, 10)
	if err == nil || n != 0 || errors.Is(err, mysql.ErrNotGranted) {
		t.Fatalf("got %d, %v, want a timeout", n, err)
	}
	release()
	if allocated(t, db, "k") != 0 {
		t.Fatalf("allocated %d after a timed-out request, want 0", allocated(t, db, "k"))
	}
	if n, err := a.Allocate(context.Background(), "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
}

// The server's own lock wait timeout is an error of the one request: it is
// not repeated, records nothing, and the next request works.
func TestLockWaitTimeoutIsNotRepeated(t *testing.T) {
	db := openDB(t)
	addKey(t, db, "k", 100)
	impatient := connect(t, map[string]string{"innodb_lock_wait_timeout": "1"})
	a := newAllocator(t, impatient)
	release := hold(t, db)

	begin := time.Now()
	n, err := a.Allocate(context.Background(), "k", 100, 10)
	var mysqlErr *driver.MySQLError
	if n != 0 || !errors.As(err, &mysqlErr) || mysqlErr.Number != 1205 || errors.Is(err, mysql.ErrNotGranted) {
		t.Fatalf("got %d, %v, want error 1205 (lock wait timeout)", n, err)
	}
	if waited := time.Since(begin); waited > 2500*time.Millisecond {
		t.Fatalf("waited %v: the request was repeated", waited)
	}
	release()
	if allocated(t, db, "k") != 0 {
		t.Fatalf("allocated %d after a timed-out request, want 0", allocated(t, db, "k"))
	}
	if n, err := a.Allocate(context.Background(), "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
}

// A request for another key does not wait for a locked one.
func TestOtherKeyIsNotBlocked(t *testing.T) {
	db := openDB(t)
	addKey(t, db, "k", 100)
	addKey(t, db, "other", 100)
	a := newAllocator(t, db)
	hold(t, db)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if n, err := a.Allocate(ctx, "other", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
	// Neither does a request for a key that has no row.
	n, err := a.Allocate(ctx, "missing", 100, 10)
	notGranted(t, "unknown key beside a locked one", n, err)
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
	again := connect(t, nil)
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
		"limit below allocated":     "UPDATE encryption_key_usage SET allocated = 5, max_encryptions = 4 WHERE key_id = 'k'",
		"enabled 2":                 "UPDATE encryption_key_usage SET enabled = 2 WHERE key_id = 'k'",
		"limit 0":                   "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('zero', 0)",
		"limit above 2^32":          "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('big', 4294967297)",
		"no limit":                  "INSERT INTO encryption_key_usage (key_id) VALUES ('none')",
		"empty key":                 "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('', 5)",
		"key of 256 bytes":          "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES (REPEAT('k', 256), 5)",
		"duplicate key":             "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 5)",
	} {
		if _, err := db.Exec(stmt); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var engine string
	if err := db.QueryRow("SELECT engine FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'encryption_key_usage'").Scan(&engine); err != nil || engine != "InnoDB" {
		t.Fatalf("engine %q, %v", engine, err)
	}
	if _, err := db.Exec("INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('max', 4294967296)"); err != nil {
		t.Fatal(err)
	}
	if n, err := newAllocator(t, db).Allocate(context.Background(), "max", 1<<32, math.MaxInt64); err != nil || n != 1<<32 {
		t.Fatalf("got %d, %v, want 2^32", n, err)
	}
}

// Random requests and changes by the administrator, compared step by step
// with a model of the record that is written without SQL.
func TestRandomRequestsMatchTheModel(t *testing.T) {
	db := openDB(t)
	a := newAllocator(t, db)
	ctx := context.Background()
	type row struct {
		limit, allocated uint64
		enabled          bool
	}
	seed := time.Now().UnixNano()
	r := rand.New(rand.NewSource(seed))
	ids := []string{"a", "A", "b", "missing"}
	model := map[string]*row{}
	for _, id := range ids[:3] {
		limit := uint64(r.Intn(60) + 1)
		model[id] = &row{limit: limit, enabled: true}
		addKey(t, db, id, int64(limit))
	}
	for step := range 400 {
		id := ids[r.Intn(len(ids))]
		m := model[id]
		switch op := r.Intn(10); {
		case op < 7 || m == nil:
			declared := uint64(r.Intn(62) + 1)
			if m != nil && r.Intn(4) > 0 {
				declared = m.limit
			}
			size := uint64(r.Intn(15) + 1)
			var want uint64
			if m != nil && m.enabled && declared == m.limit && m.allocated < m.limit {
				want = min(size, m.limit-m.allocated)
				m.allocated += want
			}
			n, err := a.Allocate(ctx, id, declared, size)
			if n != want || (want == 0) != errors.Is(err, mysql.ErrNotGranted) || (want != 0 && err != nil) {
				t.Fatalf("seed %d, step %d: %q declared %d size %d: got %d, %v, want %d", seed, step, id, declared, size, n, err, want)
			}
		case op < 9:
			m.enabled = !m.enabled
			if _, err := db.Exec("UPDATE encryption_key_usage SET enabled = ? WHERE key_id = ?", m.enabled, []byte(id)); err != nil {
				t.Fatal(err)
			}
		default:
			// The limit of a record does not change.
			if _, err := db.Exec("UPDATE encryption_key_usage SET max_encryptions = ? WHERE key_id = ?", m.limit+uint64(r.Intn(5))+1, []byte(id)); err == nil {
				t.Fatalf("seed %d, step %d: the limit of %q was raised", seed, step, id)
			}
		}
		for id, m := range model {
			if got := allocated(t, db, id); uint64(got) != m.allocated || m.allocated > m.limit {
				t.Fatalf("seed %d, step %d: %q recorded %d, model %d of %d", seed, step, id, got, m.allocated, m.limit)
			}
		}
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
		"replace":              "REPLACE INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 10)",
		"upsert":               "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 10) ON DUPLICATE KEY UPDATE allocated = 0",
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
		"UPDATE encryption_key_usage SET enabled = 0 WHERE key_id = 'k'",
		"UPDATE encryption_key_usage SET enabled = 1 WHERE key_id = 'k'",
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

// A read-only server, as a replica is configured, records nothing: its
// record can be behind the source's.
func TestReadOnlyServerGrantsNothing(t *testing.T) {
	db := openDB(t)
	a := newAllocator(t, db)
	addKey(t, db, "k", 10)
	for _, variable := range []string{"read_only", "super_read_only"} {
		if _, err := db.Exec("SET GLOBAL " + variable + " = ON"); err != nil {
			t.Fatal(err)
		}
		n, err := a.Allocate(context.Background(), "k", 10, 5)
		// OFF for super_read_only leaves read_only on; clear both.
		for _, clear := range []string{"super_read_only", "read_only"} {
			if _, err := db.Exec("SET GLOBAL " + clear + " = OFF"); err != nil {
				t.Fatal(err)
			}
		}
		// With super_read_only the server itself refuses the locking read.
		if n != 0 || err == nil || (variable == "read_only" && !errors.Is(err, mysql.ErrNotPrimary)) {
			t.Fatalf("%s: got %d, %v, want ErrNotPrimary", variable, n, err)
		}
	}
	if got := allocated(t, db, "k"); got != 0 {
		t.Fatalf("recorded %d, want 0", got)
	}
	if n, err := a.Allocate(context.Background(), "k", 10, 5); err != nil || n != 5 {
		t.Fatalf("got %d, %v", n, err)
	}
}

// A server that does not write every commit through to disk records
// nothing: a crash would lose allocations whose slots were handed out.
func TestServerThatLosesCommitsGrantsNothing(t *testing.T) {
	db := openDB(t)
	a := newAllocator(t, db)
	addKey(t, db, "k", 10)
	for variable, lossy := range map[string]string{"innodb_flush_log_at_trx_commit": "2", "sync_binlog": "0"} {
		var binlog bool
		if err := db.QueryRow("SELECT @@global.log_bin").Scan(&binlog); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("SET GLOBAL " + variable + " = " + lossy); err != nil {
			t.Fatal(err)
		}
		n, err := a.Allocate(context.Background(), "k", 10, 5)
		if _, err := db.Exec("SET GLOBAL " + variable + " = 1"); err != nil {
			t.Fatal(err)
		}
		// sync_binlog decides nothing on a server without a binary log.
		if variable == "sync_binlog" && !binlog {
			if err != nil || n != 5 {
				t.Fatalf("%s without a binary log: got %d, %v", variable, n, err)
			}
			continue
		}
		if n != 0 || !errors.Is(err, mysql.ErrNotDurable) {
			t.Fatalf("%s = %s: got %d, %v, want ErrNotDurable", variable, lossy, n, err)
		}
		if got := allocated(t, db, "k"); got != 0 {
			t.Fatalf("%s: recorded %d, want 0", variable, got)
		}
	}
}
