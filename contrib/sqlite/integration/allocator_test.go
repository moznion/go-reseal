package integration_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/moznion/go-reseal/contrib/sqlite"
)

var ctx = context.Background()

// open returns a pool on path. mode is rw for the running process and rwc
// for the set-up, which alone may create the file.
func open(t *testing.T, path, mode string, pragmas ...string) *sql.DB {
	t.Helper()
	dsn := "file:" + path + "?mode=" + mode + "&_pragma=busy_timeout(5000)"
	for _, p := range pragmas {
		dsn += "&_pragma=" + p
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// setUp creates a usage file with the table, as the host's set-up does once,
// and returns its path.
func setUp(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "encryption_usage.db")
	db := open(t, path, "rwc")
	for _, statement := range sqlite.Schema {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func addKey(t *testing.T, db *sql.DB, keyID string, limit int64) {
	t.Helper()
	exec(t, db, "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES (?, ?)", keyID, limit)
}

func allocated(t *testing.T, db *sql.DB, keyID string) int64 {
	t.Helper()
	var n int64
	if err := db.QueryRow("SELECT allocated FROM encryption_key_usage WHERE key_id = ?", keyID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func newAllocator(t *testing.T, db *sql.DB, path string, others ...string) *sqlite.Allocator {
	t.Helper()
	a, err := sqlite.NewAllocator(ctx, sqlite.Config{DB: db, Path: path, OtherFiles: others})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// started is a usage file with one pool and its Allocator.
func started(t *testing.T) (*sqlite.Allocator, *sql.DB, string) {
	t.Helper()
	path := setUp(t)
	db := open(t, path, "rw")
	return newAllocator(t, db, path), db, path
}

func notGranted(t *testing.T, why string, n uint64, err error) {
	t.Helper()
	if !errors.Is(err, sqlite.ErrNotGranted) || n != 0 {
		t.Fatalf("%s: got %d, %v, want ErrNotGranted", why, n, err)
	}
}

func unusable(t *testing.T, why string, err error) {
	t.Helper()
	if !errors.Is(err, sqlite.ErrUnusableFile) {
		t.Fatalf("%s: got %v, want ErrUnusableFile", why, err)
	}
}

// Eight goroutines on eight connections request 10 slots each of a key
// limited to 23. The grants are 10, 10 and 3.
func TestLimitIsSharedByConcurrentConnections(t *testing.T) {
	a, db, _ := started(t)
	db.SetMaxOpenConns(8)
	addKey(t, db, "k", 23)

	const workers = 8
	start := make(chan struct{})
	grants := make(chan uint64, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			n, err := a.Allocate(ctx, "k", 23, 10)
			if err != nil {
				if !errors.Is(err, sqlite.ErrNotGranted) || n != 0 {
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
	if fmt.Sprint(got) != "[10 10 3]" || allocated(t, db, "k") != 23 {
		t.Fatalf("grants %v, recorded %d, want [10 10 3] and 23", got, allocated(t, db, "k"))
	}
	n, err := a.Allocate(ctx, "k", 23, 1)
	notGranted(t, "after exhaustion", n, err)
}

// busy reports whether err is SQLite's answer to a file that stayed locked
// for longer than the busy timeout.
func busy(err error) bool {
	return strings.Contains(err.Error(), "SQLITE_BUSY") || strings.Contains(err.Error(), "database is locked")
}

// Three pools on the same file, as three processes of one host have, each
// with an Allocator of its own, allocate until the key is exhausted. The
// grants add up to the limit exactly.
func TestProcessesShareOneFile(t *testing.T) {
	path := setUp(t)
	const limit = 1000
	var mu sync.Mutex
	total := uint64(0)
	var wg sync.WaitGroup
	// Every Allocator exists before the first one allocates. Creating
	// one reads the file, and under the load of the others that read
	// can outlast the busy timeout.
	allocators := make([]*sqlite.Allocator, 3)
	for p := range allocators {
		db := open(t, path, "rw")
		db.SetMaxOpenConns(4)
		if p == 0 {
			addKey(t, db, "k", limit)
		}
		allocators[p] = newAllocator(t, db, path)
	}
	for p, a := range allocators {
		for w := range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					n, err := a.Allocate(ctx, "k", limit, uint64((p*4+w)%7+1))
					if err != nil && busy(err) {
						// The file stayed locked for longer than the
						// busy timeout. That is an error of the one
						// request; like managed.UsageBudget, ask again.
						continue
					}
					if err != nil {
						if !errors.Is(err, sqlite.ErrNotGranted) {
							t.Errorf("unexpected error: %v", err)
						}
						return
					}
					mu.Lock()
					total += n
					mu.Unlock()
				}
			}()
		}
	}
	wg.Wait()
	db := open(t, path, "rw")
	if total != limit || allocated(t, db, "k") != limit {
		t.Fatalf("granted %d, recorded %d, want %d", total, allocated(t, db, "k"), limit)
	}
}

func TestUnknownAndDisabledKeys(t *testing.T) {
	a, db, _ := started(t)
	addKey(t, db, "k", 100)
	addKey(t, db, "other", 100)

	// A key without a row gets nothing, and no row is created for it.
	n, err := a.Allocate(ctx, "missing", 100, 10)
	notGranted(t, "unknown key", n, err)
	var rows int
	if err := db.QueryRow("SELECT count(*) FROM encryption_key_usage").Scan(&rows); err != nil || rows != 2 {
		t.Fatalf("%d rows, %v", rows, err)
	}
	// Key IDs are compared exactly: no case folding, no trimming.
	for _, id := range []string{"K", "k ", " k", "ｋ"} {
		n, err := a.Allocate(ctx, id, 100, 10)
		notGranted(t, fmt.Sprintf("%q", id), n, err)
	}
	if n, err := a.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
	exec(t, db, "UPDATE encryption_key_usage SET enabled = 0 WHERE key_id = 'k'")
	n, err = a.Allocate(ctx, "k", 100, 10)
	notGranted(t, "disabled key", n, err)
	if allocated(t, db, "k") != 10 || allocated(t, db, "other") != 0 {
		t.Fatal("a refused request changed the record")
	}
	if n, err := a.Allocate(ctx, "other", 100, 200); err != nil || n != 100 {
		t.Fatalf("got %d, %v, want the 100 that are left", n, err)
	}
	exec(t, db, "UPDATE encryption_key_usage SET enabled = 1 WHERE key_id = 'k'")
	if n, err := a.Allocate(ctx, "k", 100, 200); err != nil || n != 90 {
		t.Fatalf("got %d, %v, want the 90 that are left", n, err)
	}
}

func TestKeyIDsAreExact(t *testing.T) {
	a, db, _ := started(t)
	ids := []string{"key", "KEY", "kéy", "key ", "ke\xcc\x81y"}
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

func TestDeclaredLimitMustMatchTheRecord(t *testing.T) {
	a, db, _ := started(t)
	addKey(t, db, "k", 100)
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
	// The recorded limit cannot be changed to match another declaration.
	refused(t, db, "lower the limit", "UPDATE encryption_key_usage SET max_encryptions = 50 WHERE key_id = 'k'")
	refused(t, db, "raise the limit", "UPDATE encryption_key_usage SET max_encryptions = 101 WHERE key_id = 'k'")
	n, err := a.Allocate(ctx, "k", 50, 10)
	notGranted(t, "another limit", n, err)
	if n, err := a.Allocate(ctx, "k", 100, 100); err != nil || n != 90 {
		t.Fatalf("got %d, %v, want the 90 that are left", n, err)
	}
}

// The limit of a usage record is the one the key was created with.
func TestLimitOfARecordCannotChange(t *testing.T) {
	path := setUp(t)
	db := open(t, path, "rw")
	addKey(t, db, "k", 10)
	for name, stmt := range map[string]string{
		"raise":           "UPDATE encryption_key_usage SET max_encryptions = 11 WHERE key_id = 'k'",
		"raise to 2^32":   "UPDATE encryption_key_usage SET max_encryptions = 4294967296 WHERE key_id = 'k'",
		"lower":           "UPDATE encryption_key_usage SET max_encryptions = 9 WHERE key_id = 'k'",
		"raise all":       "UPDATE encryption_key_usage SET max_encryptions = max_encryptions + 1",
		"with allocated":  "UPDATE encryption_key_usage SET max_encryptions = 20, allocated = 5 WHERE key_id = 'k'",
		"or replace":      "UPDATE OR REPLACE encryption_key_usage SET max_encryptions = 20 WHERE key_id = 'k'",
		"upsert":          "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 20) ON CONFLICT (key_id) DO UPDATE SET max_encryptions = 20",
		"replace":         "INSERT OR REPLACE INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 20)",
		"insert a second": "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 20)",
	} {
		refused(t, db, name, stmt)
	}
	var limit int64
	if err := db.QueryRow("SELECT max_encryptions FROM encryption_key_usage WHERE key_id = 'k'").Scan(&limit); err != nil || limit != 10 {
		t.Fatalf("limit %d, %v, want 10", limit, err)
	}
	// The same value is no change.
	exec(t, db, "UPDATE encryption_key_usage SET max_encryptions = 10, enabled = 0 WHERE key_id = 'k'")
}

// The application holds the write lock of its own database, in a file of
// its own, while a refill commits. Rolling the application back and opening
// the usage file again leaves the allocation in place.
func TestApplicationTransactionDoesNotBlockOrUndo(t *testing.T) {
	path := setUp(t)
	appPath := filepath.Join(t.TempDir(), "application.db")
	app := open(t, appPath, "rwc")
	exec(t, app, "CREATE TABLE orders (id INTEGER PRIMARY KEY)")
	db := open(t, path, "rw")
	addKey(t, db, "k", 100)
	a := newAllocator(t, db, path, appPath)

	business, err := app.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = business.Close() }()
	if _, err := business.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	if _, err := business.ExecContext(ctx, "INSERT INTO orders (id) VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if n, err := a.Allocate(short, "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v while the application held its write lock", n, err)
	}
	if _, err := business.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	again := open(t, path, "rw")
	if allocated(t, again, "k") != 10 {
		t.Fatalf("allocated %d after the roll-back and a reopen, want 10", allocated(t, again, "k"))
	}
	if n, err := newAllocator(t, again, path, appPath).Allocate(ctx, "k", 100, 200); err != nil || n != 90 {
		t.Fatalf("got %d, %v, want the 90 that are left", n, err)
	}
}

// The usage file must not be a database of the application, whatever name
// leads to it.
func TestSameFileIsRefused(t *testing.T) {
	path := setUp(t)
	dir := t.TempDir()
	symlink, hardlink := filepath.Join(dir, "symlink.db"), filepath.Join(dir, "hardlink.db")
	if err := os.Symlink(path, symlink); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, hardlink); err != nil {
		t.Fatal(err)
	}
	relative, err := filepath.Rel(mustGetwd(t), path)
	if err != nil {
		t.Fatal(err)
	}
	db := open(t, path, "rw")
	for name, other := range map[string]string{
		"same path": path, "symbolic link": symlink, "hard link": hardlink, "relative path": relative,
		"unclean path": filepath.Dir(path) + "/./" + filepath.Base(path),
	} {
		_, err := sqlite.NewAllocator(ctx, sqlite.Config{DB: db, Path: path, OtherFiles: []string{filepath.Join(dir, "application.db"), other}})
		unusable(t, name, err)
	}
	// The usage file itself may be named through a link, as long as the
	// application's file is another one.
	a := newAllocator(t, open(t, symlink, "rw"), symlink, filepath.Join(dir, "application.db"))
	addKey(t, db, "k", 10)
	if n, err := a.Allocate(ctx, "k", 10, 3); err != nil || n != 3 {
		t.Fatalf("got %d, %v", n, err)
	}
}

func mustGetwd(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return wd
}

// A missing file is an error and is not created; neither is a missing
// table. A pool that has another file open, or none, is refused.
func TestNothingIsCreated(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.db")
	// rwc: even a pool that could create the file must not get to.
	_, err := sqlite.NewAllocator(ctx, sqlite.Config{DB: open(t, missing, "rwc"), Path: missing})
	unusable(t, "missing file", err)
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("the missing file was created: %v", err)
	}
	_, err = sqlite.NewAllocator(ctx, sqlite.Config{DB: open(t, dir, "rw"), Path: dir})
	unusable(t, "directory", err)

	empty := filepath.Join(dir, "empty.db")
	exec(t, open(t, empty, "rwc"), "CREATE TABLE other (id INTEGER PRIMARY KEY)")
	db := open(t, empty, "rw")
	_, err = sqlite.NewAllocator(ctx, sqlite.Config{DB: db, Path: empty})
	unusable(t, "no table", err)
	var tables int
	if err := db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name = 'encryption_key_usage'").Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("the table was created: %d, %v", tables, err)
	}

	path := setUp(t)
	_, err = sqlite.NewAllocator(ctx, sqlite.Config{DB: open(t, empty, "rw"), Path: path})
	unusable(t, "pool on another file", err)
	memory, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = memory.Close() }()
	memory.SetMaxOpenConns(1) // every connection has a database of its own
	for _, statement := range sqlite.Schema {
		if _, err := memory.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	_, err = sqlite.NewAllocator(ctx, sqlite.Config{DB: memory, Path: path})
	unusable(t, "in-memory database", err)
	temporary, err := sql.Open("sqlite", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = temporary.Close() }()
	_, err = sqlite.NewAllocator(ctx, sqlite.Config{DB: temporary, Path: path})
	unusable(t, "temporary database", err)

	for name, cfg := range map[string]sqlite.Config{"no db": {Path: path}, "no path": {DB: db}} {
		if _, err := sqlite.NewAllocator(ctx, cfg); !errors.Is(err, sqlite.ErrInvalidArgument) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A usage file that disappears or is replaced while the process runs stops
// the allocation: the record must not start again from zero.
func TestRemovedOrReplacedFileStopsAllocation(t *testing.T) {
	a, db, path := started(t)
	db.SetMaxOpenConns(1)
	addKey(t, db, "k", 100)
	if n, err := a.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	_, err := a.Allocate(ctx, "k", 100, 10)
	unusable(t, "removed file", err)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the removed file was created again")
	}

	// A new file at the same path, with the table and a row that starts at
	// zero: an older backup, or a set-up run by mistake.
	fresh := open(t, path, "rwc")
	for _, statement := range sqlite.Schema {
		exec(t, fresh, statement)
	}
	addKey(t, fresh, "k", 100)
	_, err = a.Allocate(ctx, "k", 100, 10)
	unusable(t, "replaced file", err)
	if allocated(t, fresh, "k") != 0 {
		t.Fatal("the replacement was written to")
	}
}

// A connection that has another database attached is refused.
func TestAttachedDatabaseIsRefused(t *testing.T) {
	a, db, _ := started(t)
	db.SetMaxOpenConns(1)
	addKey(t, db, "k", 100)
	exec(t, db, "ATTACH DATABASE ? AS app", filepath.Join(t.TempDir(), "application.db"))
	_, err := a.Allocate(ctx, "k", 100, 10)
	unusable(t, "attached database", err)
	exec(t, db, "DETACH DATABASE app")
	// SQLite's own temp schema is not an attachment.
	exec(t, db, "CREATE TEMP TABLE scratch (id INTEGER)")
	if n, err := a.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
}

// While another connection holds the write lock a request waits for the
// busy timeout, fails once, records nothing, and works afterwards.
func TestBusyFileRecordsNothing(t *testing.T) {
	path := setUp(t)
	db := open(t, path, "rw")
	addKey(t, db, "k", 100)
	holder, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	if _, err := holder.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	impatient, err := sql.Open("sqlite", "file:"+path+"?mode=rw&_pragma=busy_timeout(300)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = impatient.Close() }()
	impatient.SetMaxOpenConns(1)
	a := newAllocator(t, impatient, path)

	begin := time.Now()
	n, err := a.Allocate(ctx, "k", 100, 10)
	if err == nil || n != 0 || errors.Is(err, sqlite.ErrNotGranted) || errors.Is(err, sqlite.ErrUnusableFile) {
		t.Fatalf("got %d, %v, want a busy error", n, err)
	}
	if waited := time.Since(begin); waited > 2*time.Second {
		t.Fatalf("waited %v: the request was repeated", waited)
	}
	if _, err := holder.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	if allocated(t, db, "k") != 0 {
		t.Fatalf("allocated %d after a busy request, want 0", allocated(t, db, "k"))
	}
	// The one connection of the pool is usable and not inside a transaction.
	if n, err := a.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
	if allocated(t, db, "k") != 10 {
		t.Fatalf("allocated %d, want 10: the grant was not committed", allocated(t, db, "k"))
	}
}

// A refusal leaves no transaction open on the connection it used.
func TestRefusalEndsItsTransaction(t *testing.T) {
	a, db, path := started(t)
	db.SetMaxOpenConns(1)
	addKey(t, db, "k", 5)
	for range 3 {
		n, err := a.Allocate(ctx, "missing", 5, 1)
		notGranted(t, "unknown key", n, err)
	}
	if n, err := a.Allocate(ctx, "k", 5, 10); err != nil || n != 5 {
		t.Fatalf("got %d, %v", n, err)
	}
	// Seen from another pool: committed, not pending in an open transaction.
	other := open(t, path, "rw")
	if allocated(t, other, "k") != 5 {
		t.Fatalf("allocated %d, want 5", allocated(t, other, "k"))
	}
}

// The Allocator makes its connection write commits through to disk, also
// when the pool was opened with a weaker setting.
func TestSynchronousIsExtra(t *testing.T) {
	path := setUp(t)
	for _, mode := range []string{"DELETE", "WAL"} {
		db := open(t, path, "rw", "synchronous(OFF)", "journal_mode("+mode+")")
		db.SetMaxOpenConns(1)
		var before, after int
		if err := db.QueryRow("PRAGMA synchronous").Scan(&before); err != nil || before != 0 {
			t.Fatalf("%s: synchronous %d, %v before", mode, before, err)
		}
		a := newAllocator(t, db, path)
		exec(t, db, "INSERT INTO encryption_key_usage (key_id, max_encryptions) SELECT 'k', 100 WHERE NOT EXISTS (SELECT 1 FROM encryption_key_usage WHERE key_id = 'k')")
		if n, err := a.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
			t.Fatalf("%s: got %d, %v", mode, n, err)
		}
		if err := db.QueryRow("PRAGMA synchronous").Scan(&after); err != nil || after != 3 {
			t.Fatalf("%s: synchronous %d, %v after, want 3 (EXTRA)", mode, after, err)
		}
		var fullfsync int
		if err := db.QueryRow("PRAGMA fullfsync").Scan(&fullfsync); err != nil || fullfsync != 1 {
			t.Fatalf("%s: fullfsync %d, %v after, want 1", mode, fullfsync, err)
		}
		_ = db.Close()
	}
}

func TestEndedContextRecordsNothing(t *testing.T) {
	a, db, path := started(t)
	addKey(t, db, "k", 100)
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if n, err := a.Allocate(ended, "k", 100, 10); err == nil || n != 0 {
		t.Fatalf("got %d, %v", n, err)
	}
	if allocated(t, db, "k") != 0 {
		t.Fatal("an ended context recorded slots")
	}
	if _, err := sqlite.NewAllocator(ended, sqlite.Config{DB: db, Path: path}); err == nil {
		t.Fatal("an ended context built an Allocator")
	}
}

// The table itself refuses a record outside its limit or of another type.
func TestSchemaConstraints(t *testing.T) {
	a, db, _ := started(t)
	addKey(t, db, "k", 10)
	for name, stmt := range map[string]string{
		"allocated above the limit": "UPDATE encryption_key_usage SET allocated = 11 WHERE key_id = 'k'",
		"negative allocated":        "UPDATE encryption_key_usage SET allocated = -1 WHERE key_id = 'k'",
		"limit below allocated":     "UPDATE encryption_key_usage SET allocated = 5, max_encryptions = 4 WHERE key_id = 'k'",
		"enabled 2":                 "UPDATE encryption_key_usage SET enabled = 2 WHERE key_id = 'k'",
		"text as a number":          "UPDATE encryption_key_usage SET allocated = 'many' WHERE key_id = 'k'",
		"fraction":                  "UPDATE encryption_key_usage SET allocated = 1.5 WHERE key_id = 'k'",
		"limit 0":                   "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('zero', 0)",
		"limit above 2^32":          "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('big', 4294967297)",
		"no limit":                  "INSERT INTO encryption_key_usage (key_id) VALUES ('none')",
		"empty key":                 "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('', 5)",
		"null key":                  "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES (NULL, 5)",
		"blob key":                  "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES (x'6b', 5)",
		"duplicate key":             "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 5)",
	} {
		if _, err := db.Exec(stmt); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	exec(t, db, "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('max', 4294967296)")
	if n, err := a.Allocate(ctx, "max", 1<<32, math.MaxInt64); err != nil || n != 1<<32 {
		t.Fatalf("got %d, %v, want 2^32", n, err)
	}
}

// The triggers refuse every statement that would let the record of a real
// key go back, whatever the settings of the connection, and leave the
// statements of the Allocator and the administrator alone.
func TestRecordNeverGoesBack(t *testing.T) {
	for _, pragmas := range [][]string{nil, {"recursive_triggers(1)"}, {"foreign_keys(0)"}} {
		path := setUp(t)
		db := open(t, path, "rw", pragmas...)
		a := newAllocator(t, db, path)
		addKey(t, db, "k", 10)
		addKey(t, db, "other", 10)
		if n, err := a.Allocate(ctx, "k", 10, 7); err != nil || n != 7 {
			t.Fatalf("got %d, %v", n, err)
		}
		for name, stmt := range map[string]string{
			"lower allocated":      "UPDATE encryption_key_usage SET allocated = 0 WHERE key_id = 'k'",
			"lower by one":         "UPDATE encryption_key_usage SET allocated = allocated - 1 WHERE key_id = 'k'",
			"rename":               "UPDATE encryption_key_usage SET key_id = 'k2' WHERE key_id = 'k'",
			"rename onto another":  "UPDATE OR REPLACE encryption_key_usage SET key_id = 'other' WHERE key_id = 'k'",
			"delete":               "DELETE FROM encryption_key_usage WHERE key_id = 'k'",
			"delete all":           "DELETE FROM encryption_key_usage",
			"insert or replace":    "INSERT OR REPLACE INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 10)",
			"replace":              "REPLACE INTO encryption_key_usage (key_id, allocated, max_encryptions) VALUES ('k', 0, 10)",
			"insert or ignore":     "INSERT OR IGNORE INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 10)",
			"upsert":               "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 10) ON CONFLICT (key_id) DO UPDATE SET allocated = 0",
			"replace by a rowid":   "INSERT OR REPLACE INTO encryption_key_usage (rowid, key_id, max_encryptions) VALUES (1, 'new', 10)",
			"limit below the used": "UPDATE encryption_key_usage SET max_encryptions = 6 WHERE key_id = 'k'",
		} {
			if _, err := db.Exec(stmt); err == nil {
				t.Errorf("%v, %s: accepted", pragmas, name)
			}
		}
		if got := allocated(t, db, "k"); got != 7 {
			t.Fatalf("%v: recorded %d, want 7", pragmas, got)
		}
		// What the administrator and the Allocator do still works.
		exec(t, db, "UPDATE encryption_key_usage SET enabled = 0 WHERE key_id = 'k'")
		exec(t, db, "UPDATE encryption_key_usage SET enabled = 1 WHERE key_id = 'k'")
		exec(t, db, "UPDATE encryption_key_usage SET allocated = 8 WHERE key_id = 'k'")
		if n, err := a.Allocate(ctx, "k", 10, 7); err != nil || n != 2 {
			t.Fatalf("%v: got %d, %v, want the 2 that are left", pragmas, n, err)
		}
	}
}

// Random requests and changes by the administrator, compared step by step
// with a model of the record that is written without SQL.
func TestRandomRequestsMatchTheModel(t *testing.T) {
	a, db, _ := started(t)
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
	for step := range 600 {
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
			if n != want || (want == 0) != errors.Is(err, sqlite.ErrNotGranted) || (want != 0 && err != nil) {
				t.Fatalf("seed %d, step %d: %q declared %d size %d: got %d, %v, want %d", seed, step, id, declared, size, n, err, want)
			}
		case op < 9:
			m.enabled = !m.enabled
			exec(t, db, "UPDATE encryption_key_usage SET enabled = ? WHERE key_id = ?", m.enabled, id)
		default:
			// The limit of a record does not change.
			refused(t, db, "raise the limit", "UPDATE encryption_key_usage SET max_encryptions = ? WHERE key_id = ?", m.limit+uint64(r.Intn(5))+1, id)
		}
		for id, m := range model {
			if got := allocated(t, db, id); uint64(got) != m.allocated || m.allocated > m.limit {
				t.Fatalf("seed %d, step %d: %q recorded %d, model %d of %d", seed, step, id, got, m.allocated, m.limit)
			}
		}
	}
}

// A temporary table with the name of the usage table does not stand in for
// the record: neither at start nor for an allocation.
func TestTemporaryTableDoesNotShadowTheRecord(t *testing.T) {
	path := setUp(t)
	db := open(t, path, "rw")
	db.SetMaxOpenConns(1) // the temporary table belongs to this connection

	// Only a temporary table: the file has no record.
	empty := filepath.Join(t.TempDir(), "empty.db")
	emptyDB := open(t, empty, "rwc")
	emptyDB.SetMaxOpenConns(1)
	exec(t, emptyDB, "CREATE TEMP TABLE encryption_key_usage (key_id TEXT PRIMARY KEY, allocated INTEGER, max_encryptions INTEGER, enabled INTEGER)")
	if _, err := sqlite.NewAllocator(ctx, sqlite.Config{DB: emptyDB, Path: empty}); !errors.Is(err, sqlite.ErrUnusableFile) {
		t.Fatalf("a file with a temporary usage table only: %v", err)
	}

	exec(t, db, "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k1', 10)")
	a := newAllocator(t, db, path)
	exec(t, db, "CREATE TEMP TABLE encryption_key_usage (key_id TEXT PRIMARY KEY, allocated INTEGER, max_encryptions INTEGER, enabled INTEGER)")
	exec(t, db, "INSERT INTO temp.encryption_key_usage VALUES ('k1', 0, 1000, 1), ('k2', 0, 10, 1)")

	// The limit of the temporary table is not the key's.
	if n, err := a.Allocate(ctx, "k1", 1000, 5); !errors.Is(err, sqlite.ErrNotGranted) || n != 0 {
		t.Fatalf("with the limit of the temporary table: %d, %v", n, err)
	}
	// A key that only the temporary table knows is unknown.
	if n, err := a.Allocate(ctx, "k2", 10, 5); !errors.Is(err, sqlite.ErrNotGranted) || n != 0 {
		t.Fatalf("a key of the temporary table: %d, %v", n, err)
	}
	if n, err := a.Allocate(ctx, "k1", 10, 7); err != nil || n != 7 {
		t.Fatalf("got %d, %v", n, err)
	}
	var inFile, inTemp int64
	if err := db.QueryRow("SELECT allocated FROM main.encryption_key_usage WHERE key_id = 'k1'").Scan(&inFile); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT allocated FROM temp.encryption_key_usage WHERE key_id = 'k1'").Scan(&inTemp); err != nil {
		t.Fatal(err)
	}
	if inFile != 7 || inTemp != 0 {
		t.Fatalf("recorded %d in the file and %d in the temporary table", inFile, inTemp)
	}
}

// A connection that keeps no journal on disk gets no slots: with
// journal_mode OFF a commit is not atomic, and with MEMORY a crash in the
// middle of one can corrupt the file. The modes with a journal on disk
// grant.
func TestJournalMode(t *testing.T) {
	for _, mode := range []string{"OFF", "MEMORY"} {
		path := setUp(t)
		db := open(t, path, "rw", "journal_mode("+mode+")")
		db.SetMaxOpenConns(1)
		var got string
		if err := db.QueryRow("PRAGMA main.journal_mode").Scan(&got); err != nil || !strings.EqualFold(got, mode) {
			t.Fatalf("%s: journal_mode is %q, %v", mode, got, err)
		}
		exec(t, db, "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 10)")
		a := newAllocator(t, db, path)
		n, err := a.Allocate(ctx, "k", 10, 3)
		if n != 0 || err == nil || errors.Is(err, sqlite.ErrNotGranted) || !strings.Contains(err.Error(), "journal") {
			t.Fatalf("%s: got %d, %v", mode, n, err)
		}
		if allocated(t, db, "k") != 0 {
			t.Fatalf("%s: recorded %d", mode, allocated(t, db, "k"))
		}
		// The same file through a connection with a journal on disk.
		safe := open(t, path, "rw")
		if n, err := newAllocator(t, safe, path).Allocate(ctx, "k", 10, 3); err != nil || n != 3 {
			t.Fatalf("%s: with the default journal: %d, %v", mode, n, err)
		}
		if allocated(t, safe, "k") != 3 {
			t.Fatalf("%s: recorded %d, want 3", mode, allocated(t, safe, "k"))
		}
	}
	for _, mode := range []string{"DELETE", "TRUNCATE", "PERSIST", "WAL"} {
		path := setUp(t)
		db := open(t, path, "rw", "journal_mode("+mode+")")
		db.SetMaxOpenConns(1)
		var got string
		if err := db.QueryRow("PRAGMA main.journal_mode").Scan(&got); err != nil || !strings.EqualFold(got, mode) {
			t.Fatalf("%s: journal_mode is %q, %v", mode, got, err)
		}
		exec(t, db, "INSERT INTO encryption_key_usage (key_id, max_encryptions) VALUES ('k', 10)")
		a := newAllocator(t, db, path)
		if n, err := a.Allocate(ctx, "k", 10, 3); err != nil || n != 3 {
			t.Fatalf("%s: got %d, %v", mode, n, err)
		}
		// A request that fails is rolled back.
		if n, err := a.Allocate(ctx, "k", 11, 3); !errors.Is(err, sqlite.ErrNotGranted) || n != 0 {
			t.Fatalf("%s: with another limit: %d, %v", mode, n, err)
		}
		if allocated(t, db, "k") != 3 {
			t.Fatalf("%s: recorded %d, want 3", mode, allocated(t, db, "k"))
		}
	}
}
