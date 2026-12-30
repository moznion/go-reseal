package sqlite_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/moznion/go-reseal/contrib/sqlite"
)

// fileDriver is a test double for a SQLite connection pool on one file with
// one key. It answers the statements of the Allocator like SQLite does, and
// can fail any of them — also the commit after it applied the grant: the
// acknowledgment is lost, the record stays.
type fileDriver struct {
	mu              sync.Mutex
	path            string // reported as the main database
	attached        string // when set, reported as a second database
	noMain          bool
	noTable         bool
	limit           int64
	allocated       int64
	enabled         int64
	missing         bool
	synchronous     int64
	ignoreSync      bool // the PRAGMA does not change the setting
	fullfsync       int64
	ignoreFullfsync bool   // the PRAGMA does not change the setting
	beginKeeps      bool   // a failing BEGIN has still started the transaction
	journal         string // the journal mode; empty stands for delete
	affected        *int64
	noCount         bool
	fail            map[string]error // by the start of the statement, or "=" and the whole statement

	cancelOnBegin bool // BEGIN ends the context of the request
	cancel        context.CancelFunc

	log    []string
	closed int
	inTx   int // transactions open on connections that are not closed
}

func (d *fileDriver) Connect(context.Context) (driver.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.fail["CONNECT"]; err != nil {
		return nil, err
	}
	return &fileConn{d: d}, nil
}
func (d *fileDriver) Driver() driver.Driver { return nil }

func (d *fileDriver) open() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.inTx
}

func (d *fileDriver) count(prefix string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, s := range d.log {
		if strings.HasPrefix(s, prefix) {
			n++
		}
	}
	return n
}

type fileConn struct {
	d       *fileDriver
	inTx    bool
	pending int64
}

func (c *fileConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (c *fileConn) Begin() (driver.Tx, error)           { return nil, errors.New("not supported") }
func (c *fileConn) Close() error {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	c.d.closed++
	if c.inTx {
		c.inTx = false
		c.d.inTx--
	}
	return nil
}

func statement(query string) string { return strings.Join(strings.Fields(query), " ") }

func (c *fileConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	q := statement(query)
	c.d.log = append(c.d.log, q)
	for prefix, err := range c.d.fail {
		if strings.HasPrefix(q, prefix) || prefix == "="+q {
			return nil, err
		}
	}
	switch {
	case q == "PRAGMA database_list":
		var rows [][]driver.Value
		if !c.d.noMain {
			rows = append(rows, []driver.Value{int64(0), "main", c.d.path})
		}
		rows = append(rows, []driver.Value{int64(1), "temp", ""})
		if c.d.attached != "" {
			rows = append(rows, []driver.Value{int64(2), "app", c.d.attached})
		}
		return &fileRows{cols: 3, values: rows}, nil
	case q == "PRAGMA synchronous":
		return &fileRows{cols: 1, values: [][]driver.Value{{c.d.synchronous}}}, nil
	case q == "PRAGMA fullfsync":
		return &fileRows{cols: 1, values: [][]driver.Value{{c.d.fullfsync}}}, nil
	case q == "PRAGMA main.journal_mode":
		if c.inTx {
			return nil, errors.New("the journal mode was read inside the transaction")
		}
		mode := c.d.journal
		if mode == "" {
			mode = "delete"
		}
		return &fileRows{cols: 1, values: [][]driver.Value{{mode}}}, nil
	case strings.HasPrefix(q, "SELECT count(*) FROM main.sqlite_schema"):
		n := int64(1)
		if c.d.noTable {
			n = 0
		}
		return &fileRows{cols: 1, values: [][]driver.Value{{n}}}, nil
	case strings.HasPrefix(q, "SELECT allocated, max_encryptions, enabled"):
		if !c.inTx {
			return nil, errors.New("the record was read outside a transaction")
		}
		if len(args) != 1 || args[0].Value != "k" {
			return nil, errors.New("unexpected key")
		}
		if c.d.missing {
			return &fileRows{cols: 3}, nil
		}
		return &fileRows{cols: 3, values: [][]driver.Value{{c.d.allocated, c.d.limit, c.d.enabled}}}, nil
	}
	return nil, errors.New("unexpected query: " + q)
}

func (c *fileConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	q := statement(query)
	c.d.log = append(c.d.log, q)
	// A failing COMMIT has still applied the grant.
	if q == "COMMIT" && c.inTx {
		c.d.allocated += c.pending
		c.pending = 0
	}
	if q == "BEGIN IMMEDIATE" && c.d.beginKeeps && !c.inTx {
		c.inTx = true
		c.d.inTx++
		if c.d.cancelOnBegin {
			c.d.cancel()
		}
	}
	for prefix, err := range c.d.fail {
		if strings.HasPrefix(q, prefix) || prefix == "="+q {
			return nil, err
		}
	}
	switch {
	case q == "PRAGMA synchronous = EXTRA":
		if c.inTx {
			return nil, errors.New("synchronous cannot change inside a transaction")
		}
		if !c.d.ignoreSync {
			c.d.synchronous = 3
		}
	case q == "PRAGMA fullfsync = ON":
		if !c.d.ignoreFullfsync {
			c.d.fullfsync = 1
		}
	case q == "BEGIN IMMEDIATE":
		if c.inTx {
			return nil, errors.New("cannot start a transaction within a transaction")
		}
		c.inTx = true
		c.d.inTx++
	case q == "COMMIT" || q == "ROLLBACK":
		if !c.inTx {
			return nil, errors.New("no transaction is active")
		}
		c.inTx, c.pending = false, 0
		c.d.inTx--
	case strings.HasPrefix(q, "UPDATE main.encryption_key_usage"):
		if !c.inTx || len(args) != 4 || args[1].Value != "k" {
			return nil, errors.New("unexpected update")
		}
		n, limit, least := args[0].Value.(int64), args[2].Value.(int64), args[3].Value.(int64)
		changed := int64(0)
		if c.d.enabled == 1 && limit == c.d.limit && c.d.limit-c.d.allocated >= least && n == least {
			c.pending, changed = n, 1
		}
		if c.d.affected != nil {
			changed = *c.d.affected
		}
		return fileResult{changed, c.d.noCount}, nil
	default:
		return nil, errors.New("unexpected statement: " + q)
	}
	return fileResult{}, nil
}

type fileResult struct {
	n       int64
	noCount bool
}

func (r fileResult) LastInsertId() (int64, error) { return 0, errors.New("not supported") }
func (r fileResult) RowsAffected() (int64, error) {
	if r.noCount {
		return 0, errors.New("no count")
	}
	return r.n, nil
}

type fileRows struct {
	cols   int
	values [][]driver.Value
}

func (r *fileRows) Columns() []string { return make([]string, r.cols) }
func (r *fileRows) Close() error      { return nil }
func (r *fileRows) Next(dest []driver.Value) error {
	if len(r.values) == 0 {
		return io.EOF
	}
	copy(dest, r.values[0])
	r.values = r.values[1:]
	return nil
}

var ctx = context.Background()

// usageFile creates an empty file that stands for the usage file.
func usageFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "encryption_usage.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// build returns an Allocator on the double. One connection, so that a
// transaction left open would be met by the next request.
func build(t *testing.T, d *fileDriver) (*sqlite.Allocator, error) {
	t.Helper()
	if d.path == "" {
		d.path = usageFile(t)
	}
	db := sql.OpenDB(d)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return sqlite.NewAllocator(ctx, sqlite.Config{DB: db, Path: d.path})
}

func mustBuild(t *testing.T, d *fileDriver) *sqlite.Allocator {
	t.Helper()
	a, err := build(t, d)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestArgumentsAreValidatedBeforeTheDatabase(t *testing.T) {
	d := &fileDriver{limit: 100, enabled: 1}
	a := mustBuild(t, d)
	before := len(d.log)
	for name, call := range map[string]func() (uint64, error){
		"empty key":       func() (uint64, error) { return a.Allocate(ctx, "", 10, 1) },
		"invalid UTF-8":   func() (uint64, error) { return a.Allocate(ctx, "k\xff", 10, 1) },
		"NUL":             func() (uint64, error) { return a.Allocate(ctx, "k\x00", 10, 1) },
		"limit 0":         func() (uint64, error) { return a.Allocate(ctx, "k", 0, 1) },
		"limit over 2^32": func() (uint64, error) { return a.Allocate(ctx, "k", 1<<32+1, 1) },
		"size 0":          func() (uint64, error) { return a.Allocate(ctx, "k", 10, 0) },
		"size too large":  func() (uint64, error) { return a.Allocate(ctx, "k", 10, math.MaxInt64+1) },
	} {
		if n, err := call(); !errors.Is(err, sqlite.ErrInvalidArgument) || n != 0 {
			t.Errorf("%s: got %d, %v", name, n, err)
		}
	}
	if len(d.log) != before {
		t.Fatalf("an invalid argument reached the database: %v", d.log[before:])
	}
}

// The double behaves like the table for the plain cases, and the statements
// run in the order that makes the grant safe.
func TestDriverDoubleGrants(t *testing.T) {
	d := &fileDriver{limit: 23, enabled: 1}
	a := mustBuild(t, d)
	start := len(d.log)
	if n, err := a.Allocate(ctx, "k", 23, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
	want := []string{"PRAGMA database_list", "PRAGMA synchronous = EXTRA", "PRAGMA synchronous", "PRAGMA fullfsync = ON", "PRAGMA fullfsync", "PRAGMA main.journal_mode", "BEGIN IMMEDIATE", "SELECT", "UPDATE", "COMMIT"}
	got := d.log[start:]
	if len(got) != len(want) {
		t.Fatalf("statements %q", got)
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Fatalf("statement %d is %q, want %q", i, got[i], want[i])
		}
	}
	var grants []uint64
	for range 4 {
		n, err := a.Allocate(ctx, "k", 23, 10)
		if err != nil {
			if !errors.Is(err, sqlite.ErrNotGranted) {
				t.Fatal(err)
			}
			continue
		}
		grants = append(grants, n)
	}
	if len(grants) != 2 || grants[0] != 10 || grants[1] != 3 || d.allocated != 23 {
		t.Fatalf("grants %v, recorded %d", grants, d.allocated)
	}
	// Every refusal ended its transaction; no connection was thrown away.
	if d.count("BEGIN") != 5 || d.count("COMMIT") != 3 || d.count("ROLLBACK") != 2 || d.closed != 0 {
		t.Fatalf("%d begins, %d commits, %d rollbacks, %d closed", d.count("BEGIN"), d.count("COMMIT"), d.count("ROLLBACK"), d.closed)
	}
}

// The file recorded the grant, but the commit reports an error. The caller
// gets no slots, the Allocator does not ask again on its own, and the
// connection — whose transaction can no longer be ended — is thrown away.
func TestAmbiguousCommitGrantsNothing(t *testing.T) {
	lost := errors.New("disk I/O error during commit")
	d := &fileDriver{limit: 100, enabled: 1, fail: map[string]error{"COMMIT": lost}}
	a := mustBuild(t, d)

	n, err := a.Allocate(ctx, "k", 100, 10)
	if n != 0 || !errors.Is(err, lost) || errors.Is(err, sqlite.ErrNotGranted) {
		t.Fatalf("got %d, %v, want 0 and the commit error", n, err)
	}
	if d.count("BEGIN") != 1 || d.count("UPDATE") != 1 || d.count("COMMIT") != 1 {
		t.Fatalf("statements %q: want one transaction, no second grant", d.log)
	}
	if d.allocated != 10 {
		t.Fatalf("recorded %d, want the 10 that stay lost", d.allocated)
	}
	// The next call is a new request; the lost slots are not handed out.
	d.mu.Lock()
	d.fail = nil
	d.mu.Unlock()
	if n, err := a.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
	if d.allocated != 20 {
		t.Fatalf("recorded %d, want 20", d.allocated)
	}
}

// A failure inside the transaction rolls it back. When the roll-back fails
// too, the connection is not used again.
func TestFailuresRollBack(t *testing.T) {
	zero, two := int64(0), int64(2)
	busy := errors.New("database is locked (5) (SQLITE_BUSY)")
	for name, tc := range map[string]struct {
		d                 *fileDriver
		begins, rollbacks int
		closed            int
	}{
		// The roll-back after a failed BEGIN finds no transaction; the
		// connection stays in the pool.
		"begin error":       {&fileDriver{limit: 100, enabled: 1, fail: map[string]error{"BEGIN": busy}}, 1, 1, 0},
		"set fullfsync":     {&fileDriver{limit: 100, enabled: 1, fail: map[string]error{"PRAGMA fullfsync = ON": busy}}, 0, 0, 0},
		"read fullfsync":    {&fileDriver{limit: 100, enabled: 1, fail: map[string]error{"=PRAGMA fullfsync": busy}}, 0, 0, 0},
		"fullfsync stays":   {&fileDriver{limit: 100, enabled: 1, ignoreFullfsync: true}, 0, 0, 0},
		"select error":      {&fileDriver{limit: 100, enabled: 1, fail: map[string]error{"SELECT allocated": busy}}, 1, 1, 0},
		"update error":      {&fileDriver{limit: 100, enabled: 1, fail: map[string]error{"UPDATE": busy}}, 1, 1, 0},
		"no row changed":    {&fileDriver{limit: 100, enabled: 1, affected: &zero}, 1, 1, 0},
		"two rows changed":  {&fileDriver{limit: 100, enabled: 1, affected: &two}, 1, 1, 0},
		"unknown count":     {&fileDriver{limit: 100, enabled: 1, noCount: true}, 1, 1, 0},
		"roll-back fails":   {&fileDriver{limit: 100, enabled: 1, fail: map[string]error{"UPDATE": busy, "ROLLBACK": busy}}, 1, 1, 1},
		"set synchronous":   {&fileDriver{limit: 100, enabled: 1, fail: map[string]error{"PRAGMA synchronous = EXTRA": busy}}, 0, 0, 0},
		"read synchronous":  {&fileDriver{limit: 100, enabled: 1, fail: map[string]error{"=PRAGMA synchronous": busy}}, 0, 0, 0},
		"synchronous stays": {&fileDriver{limit: 100, enabled: 1, synchronous: 1, ignoreSync: true}, 0, 0, 0},
		"read journal mode": {&fileDriver{limit: 100, enabled: 1, fail: map[string]error{"PRAGMA main.journal_mode": busy}}, 0, 0, 0},
		"journal off":       {&fileDriver{limit: 100, enabled: 1, journal: "off"}, 0, 0, 0},
		"journal in memory": {&fileDriver{limit: 100, enabled: 1, journal: "MEMORY"}, 0, 0, 0},
		"unknown journal":   {&fileDriver{limit: 100, enabled: 1, journal: "wal2"}, 0, 0, 0},
	} {
		d := tc.d
		a := mustBuild(t, d)
		n, err := a.Allocate(ctx, "k", 100, 10)
		if n != 0 || err == nil || errors.Is(err, sqlite.ErrNotGranted) || errors.Is(err, sqlite.ErrInvalidArgument) || errors.Is(err, sqlite.ErrUnusableFile) {
			t.Errorf("%s: got %d, %v", name, n, err)
		}
		if d.count("BEGIN") != tc.begins || d.count("ROLLBACK") != tc.rollbacks || d.count("COMMIT") != 0 || d.closed != tc.closed || d.allocated != 0 {
			t.Errorf("%s: statements %q, %d closed, recorded %d", name, d.log, d.closed, d.allocated)
		}
	}
}

// Only EXTRA (3) keeps a commit after a loss of power in every journal
// mode: with FULL (2) a deleted journal can come back and undo it.
func TestSynchronousLevel(t *testing.T) {
	d := &fileDriver{limit: 100, enabled: 1}
	a := mustBuild(t, d)
	d.ignoreSync = true
	for _, level := range []int64{0, 1, 2} {
		d.synchronous = level
		if n, err := a.Allocate(ctx, "k", 100, 10); err == nil || n != 0 || d.count("BEGIN") != 0 {
			t.Fatalf("got %d, %v with synchronous %d", n, err, level)
		}
	}
	d.synchronous = 3
	if n, err := a.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("synchronous EXTRA: got %d, %v", n, err)
	}
}

// A driver that stops waiting when the context ends can report an error for
// a BEGIN IMMEDIATE that SQLite carried out. The transaction, and with it
// the write lock of the file, must not go back to the pool.
func TestFailedBeginLeavesNoTransaction(t *testing.T) {
	interrupted := errors.New("interrupted (9)")
	d := &fileDriver{limit: 100, enabled: 1, beginKeeps: true, fail: map[string]error{"BEGIN": interrupted}}
	a := mustBuild(t, d)
	if n, err := a.Allocate(ctx, "k", 100, 10); n != 0 || !errors.Is(err, interrupted) {
		t.Fatalf("got %d, %v", n, err)
	}
	if d.count("ROLLBACK") != 1 || d.open() != 0 {
		t.Fatalf("statements %q, %d transactions open", d.log, d.open())
	}
	d.mu.Lock()
	d.fail, d.beginKeeps = nil, false
	d.mu.Unlock()
	if n, err := a.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("after the failure: got %d, %v", n, err)
	}

	// The roll-back fails as well and the context has ended: nothing is
	// known about the connection, so it is thrown away.
	d = &fileDriver{limit: 100, enabled: 1, beginKeeps: true, cancelOnBegin: true, fail: map[string]error{"BEGIN": interrupted, "ROLLBACK": interrupted}}
	a = mustBuild(t, d)
	ended, cancel := context.WithCancel(ctx)
	defer cancel()
	d.cancel = cancel
	if n, err := a.Allocate(ended, "k", 100, 10); n != 0 || err == nil {
		t.Fatalf("got %d, %v", n, err)
	}
	if d.closed != 1 {
		t.Fatalf("%d connections closed, want the one whose transaction may be open", d.closed)
	}
}

// The journal modes that keep a journal on disk are accepted, in any case of
// letters.
func TestJournalModesOnDisk(t *testing.T) {
	for _, mode := range []string{"delete", "truncate", "persist", "wal", "WAL", "Delete"} {
		d := &fileDriver{limit: 100, enabled: 1, journal: mode}
		if n, err := mustBuild(t, d).Allocate(ctx, "k", 100, 10); err != nil || n != 10 || d.allocated != 10 {
			t.Errorf("%s: got %d, %v", mode, n, err)
		}
	}
}

// A record that the table's constraints rule out is an error, and nothing is
// added to it.
func TestRecordOutOfRangeIsAnError(t *testing.T) {
	for name, d := range map[string]*fileDriver{
		"limit 0":                {limit: 0, enabled: 1},
		"limit above 2^32":       {limit: 1<<32 + 1, enabled: 1},
		"negative allocated":     {limit: 100, allocated: -1, enabled: 1},
		"allocated above limit":  {limit: 100, allocated: 101, enabled: 1},
		"enabled neither 0 or 1": {limit: 100, enabled: 2},
	} {
		a := mustBuild(t, d)
		n, err := a.Allocate(ctx, "k", 100, 10)
		if n != 0 || err == nil || errors.Is(err, sqlite.ErrNotGranted) || errors.Is(err, sqlite.ErrInvalidArgument) {
			t.Errorf("%s: got %d, %v", name, n, err)
		}
		if d.count("UPDATE") != 0 || d.count("COMMIT") != 0 || d.count("ROLLBACK") != 1 {
			t.Errorf("%s: statements %q", name, d.log)
		}
	}
}

// What the row says under the write lock decides a refusal, without an
// update.
func TestRefusalsFromTheRow(t *testing.T) {
	for name, d := range map[string]*fileDriver{
		"no row":       {missing: true},
		"disabled":     {limit: 100, enabled: 0},
		"exhausted":    {limit: 100, allocated: 100, enabled: 1},
		"lower limit":  {limit: 99, enabled: 1},
		"higher limit": {limit: 101, enabled: 1},
	} {
		a := mustBuild(t, d)
		n, err := a.Allocate(ctx, "k", 100, 10)
		if n != 0 || !errors.Is(err, sqlite.ErrNotGranted) {
			t.Errorf("%s: got %d, %v", name, n, err)
		}
		if d.count("UPDATE") != 0 || d.count("COMMIT") != 0 || d.count("ROLLBACK") != 1 {
			t.Errorf("%s: statements %q", name, d.log)
		}
	}
}

// What a connection reports about its databases is checked at start and
// before every transaction.
func TestConnectionsAreChecked(t *testing.T) {
	other := usageFile(t)
	broken := errors.New("disk I/O error")
	for name, change := range map[string]func(*fileDriver){
		"in memory":        func(d *fileDriver) { d.path = "" },
		"another file":     func(d *fileDriver) { d.path = other },
		"a file that left": func(d *fileDriver) { d.path = filepath.Join(filepath.Dir(other), "gone.db") },
		"attached":         func(d *fileDriver) { d.attached = other },
		"no main":          func(d *fileDriver) { d.noMain = true },
	} {
		// At start.
		d := &fileDriver{limit: 100, enabled: 1}
		path := usageFile(t)
		d.path = path
		change(d)
		db := sql.OpenDB(d)
		_, err := sqlite.NewAllocator(ctx, sqlite.Config{DB: db, Path: path})
		if !errors.Is(err, sqlite.ErrUnusableFile) {
			t.Errorf("%s at start: %v", name, err)
		}
		_ = db.Close()

		// While running.
		d = &fileDriver{limit: 100, enabled: 1}
		a := mustBuild(t, d)
		d.mu.Lock()
		change(d)
		d.mu.Unlock()
		n, err := a.Allocate(ctx, "k", 100, 10)
		if n != 0 || !errors.Is(err, sqlite.ErrUnusableFile) || d.count("BEGIN") != 0 {
			t.Errorf("%s while running: got %d, %v, statements %q", name, n, err, d.log)
		}
	}

	d := &fileDriver{limit: 100, enabled: 1, noTable: true}
	if _, err := build(t, d); !errors.Is(err, sqlite.ErrUnusableFile) {
		t.Errorf("no table: %v", err)
	}
	for name, prefix := range map[string]string{"connect": "CONNECT", "list": "PRAGMA database_list", "schema": "SELECT count(*)"} {
		d := &fileDriver{limit: 100, enabled: 1, fail: map[string]error{prefix: broken}}
		if _, err := build(t, d); !errors.Is(err, broken) || errors.Is(err, sqlite.ErrUnusableFile) {
			t.Errorf("%s fails at start: %v", name, err)
		}
	}
	for name, prefix := range map[string]string{"connect": "CONNECT", "list": "PRAGMA database_list"} {
		d := &fileDriver{limit: 100, enabled: 1}
		a := mustBuild(t, d)
		d.mu.Lock()
		d.fail = map[string]error{prefix: broken}
		d.mu.Unlock()
		if name == "connect" {
			// The pool holds a connection from the start; make it open a new one.
			d2 := &fileDriver{limit: 100, enabled: 1, path: d.path, fail: map[string]error{}}
			db := sql.OpenDB(d2)
			db.SetMaxIdleConns(0)
			a2, err := sqlite.NewAllocator(ctx, sqlite.Config{DB: db, Path: d.path})
			if err != nil {
				t.Fatal(err)
			}
			d2.mu.Lock()
			d2.fail["CONNECT"] = broken
			d2.mu.Unlock()
			a, d = a2, d2
			t.Cleanup(func() { _ = db.Close() })
		}
		if n, err := a.Allocate(ctx, "k", 100, 10); n != 0 || !errors.Is(err, broken) || d.count("BEGIN") != 0 {
			t.Errorf("%s fails while running: got %d, %v", name, n, err)
		}
	}
}

// A record that shows fewer slots than the Allocator saw committed went
// back: nothing is granted for the key from then on, also when the record
// passes the old value again.
func TestRecordThatWentBackGrantsNothing(t *testing.T) {
	d := &fileDriver{limit: 100, enabled: 1}
	a := mustBuild(t, d)
	for range 2 {
		if n, err := a.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
			t.Fatalf("got %d, %v", n, err)
		}
	}
	// Another process allocates: the record only grows.
	d.mu.Lock()
	d.allocated = 40
	d.mu.Unlock()
	if n, err := a.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("after another writer: got %d, %v", n, err)
	}
	// A restore: 49 is below the 50 this Allocator saw.
	updates, commits, rollbacks := d.count("UPDATE"), d.count("COMMIT"), d.count("ROLLBACK")
	d.mu.Lock()
	d.allocated = 49
	d.mu.Unlock()
	if n, err := a.Allocate(ctx, "k", 100, 10); n != 0 || !errors.Is(err, sqlite.ErrRecordWentBack) {
		t.Fatalf("after the restore: got %d, %v", n, err)
	}
	if d.count("UPDATE") != updates || d.count("COMMIT") != commits || d.count("ROLLBACK") != rollbacks+1 || d.allocated != 49 || d.inTx != 0 {
		t.Fatalf("statements %q, recorded %d", d.log, d.allocated)
	}
	d.mu.Lock()
	d.allocated = 60
	statements := len(d.log)
	d.mu.Unlock()
	if n, err := a.Allocate(ctx, "k", 100, 10); n != 0 || !errors.Is(err, sqlite.ErrRecordWentBack) {
		t.Fatalf("later: got %d, %v", n, err)
	}
	if len(d.log) != statements || d.allocated != 60 {
		t.Fatalf("the record was read or changed again: %q", d.log[statements:])
	}
}
