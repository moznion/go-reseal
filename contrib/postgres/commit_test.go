package postgres_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/moznion/go-reseal/contrib/postgres"
)

// ledgerDriver is a test double for a database. It applies the allocation
// like the real statement does, and can fail the commit after it applied it:
// the acknowledgment is lost, the record stays.
type ledgerDriver struct {
	mu        sync.Mutex
	limit     int64
	allocated int64
	queries   int
	commits   int
	rollbacks int
	commitErr error  // returned by Commit after the grant was recorded
	queryErr  error  // returned by the statement
	grant     *int64 // when set, returned instead of the computed grant
	// What the server reports about itself; the zero values stand for a
	// primary that writes through to disk.
	synchronous string
	fsync       string
	recovery    bool
	prepares    int
	statements  []string // the statements on the usage table
}

func (d *ledgerDriver) Connect(context.Context) (driver.Conn, error) { return &ledgerConn{d: d}, nil }
func (d *ledgerDriver) Driver() driver.Driver                        { return nil }

type ledgerConn struct {
	d       *ledgerDriver
	pending int64
}

func (c *ledgerConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (c *ledgerConn) Close() error                        { return nil }
func (c *ledgerConn) Begin() (driver.Tx, error)           { return c, nil }
func (c *ledgerConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return c, nil
}

func (c *ledgerConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if strings.Contains(query, "synchronous_commit") && len(args) == 0 {
		c.d.prepares++
		synchronous, fsync := c.d.synchronous, c.d.fsync
		if synchronous == "" {
			synchronous = "on"
		}
		if fsync == "" {
			fsync = "on"
		}
		return &ledgerRows{values: [][]driver.Value{{synchronous, fsync, c.d.recovery}}}, nil
	}
	c.d.queries++
	c.d.statements = append(c.d.statements, query)
	if c.d.queryErr != nil {
		return nil, c.d.queryErr
	}
	if !strings.Contains(query, "encryption_key_usage") || len(args) != 3 {
		return nil, errors.New("unexpected statement")
	}
	size, declared := args[1].Value.(int64), args[2].Value.(int64)
	left := c.d.limit - c.d.allocated
	if declared != c.d.limit || left <= 0 {
		return &ledgerRows{}, nil
	}
	n := min(size, left)
	c.pending = n
	if c.d.grant != nil {
		n = *c.d.grant
	}
	return &ledgerRows{values: [][]driver.Value{{n, c.d.allocated + c.pending}}}, nil
}

func (c *ledgerConn) Commit() error {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	c.d.commits++
	c.d.allocated += c.pending
	c.pending = 0
	return c.d.commitErr
}

func (c *ledgerConn) Rollback() error {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	c.d.rollbacks++
	c.pending = 0
	return nil
}

type ledgerRows struct{ values [][]driver.Value }

func (r *ledgerRows) Columns() []string {
	if len(r.values) > 0 && len(r.values[0]) == 3 {
		return []string{"synchronous_commit", "fsync", "recovery"}
	}
	return []string{"n", "allocated"}
}
func (r *ledgerRows) Close() error { return nil }
func (r *ledgerRows) Next(dest []driver.Value) error {
	if len(r.values) == 0 {
		return io.EOF
	}
	copy(dest, r.values[0])
	r.values = r.values[1:]
	return nil
}

func ledgerAllocator(t *testing.T, d *ledgerDriver) *postgres.Allocator {
	t.Helper()
	db := sql.OpenDB(d)
	t.Cleanup(func() { _ = db.Close() })
	a, err := postgres.NewAllocator(db)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// The double behaves like the table for the plain cases, so the tests below
// exercise the Allocator and not only the double.
func TestDriverDoubleGrants(t *testing.T) {
	d := &ledgerDriver{limit: 23}
	a := ledgerAllocator(t, d)
	var got []uint64
	for range 5 {
		n, err := a.Allocate(context.Background(), "k", 23, 10)
		if err != nil {
			if !errors.Is(err, postgres.ErrNotGranted) {
				t.Fatal(err)
			}
			continue
		}
		got = append(got, n)
	}
	if len(got) != 3 || got[0] != 10 || got[1] != 10 || got[2] != 3 || d.allocated != 23 {
		t.Fatalf("grants %v, recorded %d", got, d.allocated)
	}
	if n, err := a.Allocate(context.Background(), "k", 24, 10); !errors.Is(err, postgres.ErrNotGranted) || n != 0 {
		t.Fatalf("got %d, %v for another limit", n, err)
	}
}

// The database recorded the grant, but the commit reports an error: the
// acknowledgment was lost. The caller gets no slots, and the Allocator does
// not ask again on its own.
func TestAmbiguousCommitGrantsNothing(t *testing.T) {
	lost := errors.New("connection reset during commit")
	d := &ledgerDriver{limit: 100, commitErr: lost}
	a := ledgerAllocator(t, d)

	n, err := a.Allocate(context.Background(), "k", 100, 10)
	if n != 0 || !errors.Is(err, lost) || errors.Is(err, postgres.ErrNotGranted) {
		t.Fatalf("got %d, %v, want 0 and the commit error", n, err)
	}
	if d.queries != 1 || d.commits != 1 {
		t.Fatalf("%d statements, %d commits, want one of each: no second grant", d.queries, d.commits)
	}
	if d.allocated != 10 {
		t.Fatalf("recorded %d, want the 10 that stay lost", d.allocated)
	}
	// The next call is a new request; the lost slots are not handed out.
	d.mu.Lock()
	d.commitErr = nil
	d.mu.Unlock()
	if n, err := a.Allocate(context.Background(), "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
	if d.allocated != 20 {
		t.Fatalf("recorded %d, want 20", d.allocated)
	}
}

// A failed statement and a grant outside the request are errors, and the
// transaction is rolled back instead of committed.
func TestFailuresRollBack(t *testing.T) {
	zero, tooMany := int64(0), int64(11)
	for name, d := range map[string]*ledgerDriver{
		"statement error": {limit: 100, queryErr: errors.New("syntax error")},
		"grant of 0":      {limit: 100, grant: &zero},
		"grant above":     {limit: 100, grant: &tooMany},
	} {
		a := ledgerAllocator(t, d)
		n, err := a.Allocate(context.Background(), "k", 100, 10)
		if n != 0 || err == nil || errors.Is(err, postgres.ErrNotGranted) {
			t.Errorf("%s: got %d, %v", name, n, err)
		}
		if d.commits != 0 || d.rollbacks != 1 || d.allocated != 0 {
			t.Errorf("%s: %d commits, %d rollbacks, recorded %d", name, d.commits, d.rollbacks, d.allocated)
		}
	}
}

// A server that does not write commits through to disk, or is in recovery,
// is refused before the record is touched.
func TestServerThatLosesCommitsIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		d    *ledgerDriver
		want error
	}{
		"fsync off":                      {&ledgerDriver{limit: 100, fsync: "off"}, postgres.ErrNotDurable},
		"synchronous_commit stays off":   {&ledgerDriver{limit: 100, synchronous: "off"}, postgres.ErrNotDurable},
		"synchronous_commit stays local": {&ledgerDriver{limit: 100, synchronous: "local"}, postgres.ErrNotDurable},
		"in recovery":                    {&ledgerDriver{limit: 100, recovery: true}, postgres.ErrNotPrimary},
	} {
		n, err := ledgerAllocator(t, tc.d).Allocate(context.Background(), "k", 100, 10)
		if n != 0 || !errors.Is(err, tc.want) {
			t.Errorf("%s: got %d, %v", name, n, err)
		}
		if tc.d.prepares != 1 || tc.d.queries != 0 || tc.d.commits != 0 || tc.d.rollbacks != 1 || tc.d.allocated != 0 {
			t.Errorf("%s: %d statements, %d commits, %d rollbacks, recorded %d", name, tc.d.queries, tc.d.commits, tc.d.rollbacks, tc.d.allocated)
		}
	}
	d := &ledgerDriver{limit: 100, synchronous: "remote_apply"}
	if n, err := ledgerAllocator(t, d).Allocate(context.Background(), "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("remote_apply: got %d, %v", n, err)
	}
}

// A record that shows fewer slots than the Allocator saw committed went
// back: nothing is granted for the key from then on, also when the record
// passes the old value again.
func TestRecordThatWentBackGrantsNothing(t *testing.T) {
	d := &ledgerDriver{limit: 100}
	a := ledgerAllocator(t, d)
	ctx := context.Background()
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
	d.mu.Lock()
	d.allocated, d.commits, d.rollbacks = 49, 0, 0
	d.mu.Unlock()
	if n, err := a.Allocate(ctx, "k", 100, 10); n != 0 || !errors.Is(err, postgres.ErrRecordWentBack) {
		t.Fatalf("after the restore: got %d, %v", n, err)
	}
	if d.commits != 0 || d.rollbacks != 1 || d.allocated != 49 {
		t.Fatalf("%d commits, %d rollbacks, recorded %d", d.commits, d.rollbacks, d.allocated)
	}
	d.mu.Lock()
	d.allocated = 60
	queries := d.queries
	d.mu.Unlock()
	if n, err := a.Allocate(ctx, "k", 100, 10); n != 0 || !errors.Is(err, postgres.ErrRecordWentBack) {
		t.Fatalf("later: got %d, %v", n, err)
	}
	if d.queries != queries || d.allocated != 60 {
		t.Fatalf("the record was read or changed again: %d statements, recorded %d", d.queries-queries, d.allocated)
	}
	// The record at exactly the watermark did not go back.
	d2 := &ledgerDriver{limit: 100}
	a2 := ledgerAllocator(t, d2)
	for range 3 {
		if n, err := a2.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
			t.Fatalf("got %d, %v", n, err)
		}
	}
	// A commit whose outcome is unknown does not raise the watermark.
	d3 := &ledgerDriver{limit: 100, commitErr: errors.New("connection reset during commit")}
	a3 := ledgerAllocator(t, d3)
	if _, err := a3.Allocate(ctx, "k", 100, 10); err == nil {
		t.Fatal("no error")
	}
	d3.mu.Lock()
	d3.commitErr, d3.allocated = nil, 0
	d3.mu.Unlock()
	if n, err := a3.Allocate(ctx, "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("after an unknown commit: got %d, %v", n, err)
	}
}

// InSchema puts the schema, as a quoted identifier, before every name of
// the table: in the statement and in the name whose kind of table is
// checked. Names the statements cannot hold are refused.
func TestInSchema(t *testing.T) {
	for name, schema := range map[string]string{"empty": "", "NUL": "a\x00b", "quote": "a'b", "backslash": "a\\b", "invalid UTF-8": "\xff"} {
		db := sql.OpenDB(&ledgerDriver{})
		if _, err := postgres.NewAllocator(db, postgres.InSchema(schema)); !errors.Is(err, postgres.ErrInvalidArgument) {
			t.Errorf("Allocator, %s: %v", name, err)
		}
		if _, err := postgres.NewKeyStore(db, postgres.InSchema(schema)); !errors.Is(err, postgres.ErrInvalidArgument) {
			t.Errorf("KeyStore, %s: %v", name, err)
		}
		if _, err := postgres.NewWrappedKeyStore(db, postgres.InSchema(schema)); !errors.Is(err, postgres.ErrInvalidArgument) {
			t.Errorf("WrappedKeyStore, %s: %v", name, err)
		}
		_ = db.Close()
	}
	d := &ledgerDriver{limit: 100}
	db := sql.OpenDB(d)
	defer func() { _ = db.Close() }()
	a, err := postgres.NewAllocator(db, nil, postgres.InSchema(`Re"seal`))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := a.Allocate(context.Background(), "k", 100, 10); err != nil || n != 10 {
		t.Fatalf("got %d, %v", n, err)
	}
	statement := d.statements[0]
	const qualified = `"Re""seal".encryption_key_usage`
	if strings.Count(statement, "encryption_key_usage") != 3 || strings.Count(statement, qualified) != 3 || !strings.Contains(statement, "'"+qualified+"'::pg_catalog.regclass") {
		t.Fatalf("statement:\n%s", statement)
	}
	// Without the option the statement is the one of the package.
	d2 := &ledgerDriver{limit: 100}
	if _, err := ledgerAllocator(t, d2).Allocate(context.Background(), "k", 100, 10); err != nil || strings.Contains(d2.statements[0], `".`) {
		t.Fatalf("%v\n%s", err, d2.statements[0])
	}
}
