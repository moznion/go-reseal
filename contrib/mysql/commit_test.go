package mysql_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/moznion/go-reseal/contrib/mysql"
)

// countingConnector counts connection attempts and fails them.
type countingConnector struct{ calls int }

func (c *countingConnector) Connect(context.Context) (driver.Conn, error) {
	c.calls++
	return nil, errors.New("no database")
}
func (c *countingConnector) Driver() driver.Driver { return nil }

// ledgerDriver is a test double for a database with one key. It answers the
// two statements like the table does, and can fail the commit after it
// applied the grant: the acknowledgment is lost, the record stays.
type ledgerDriver struct {
	mu        sync.Mutex
	limit     int64
	allocated int64
	enabled   int64
	missing   bool
	readOnly  int64 // what the server reports about itself
	lossy     int64 // 1 when the server does not write every commit to disk
	selects   int
	updates   int
	commits   int
	rollbacks int
	commitErr error  // returned by Commit after the grant was recorded
	selectErr error  // returned by the SELECT
	updateErr error  // returned by the UPDATE
	affected  *int64 // when set, reported instead of the rows changed
	noCount   bool   // RowsAffected fails
	ddl       string // what SHOW CREATE TABLE answers; empty for a permanent InnoDB table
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
func (c *ledgerConn) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if sql.IsolationLevel(opts.Isolation) != sql.LevelReadCommitted || opts.ReadOnly {
		return nil, errors.New("unexpected transaction options")
	}
	return c, nil
}

func (c *ledgerConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if rows, ok := describe(query, c.d.ddl); ok {
		return rows, nil
	}
	c.d.selects++
	if c.d.selectErr != nil {
		return nil, c.d.selectErr
	}
	if !strings.Contains(query, "FOR UPDATE") || len(args) != 1 {
		return nil, errors.New("unexpected statement")
	}
	if id, ok := args[0].Value.([]byte); !ok || string(id) != "k" {
		return nil, errors.New("the key ID must be sent as bytes")
	}
	if c.d.missing {
		return &ledgerRows{}, nil
	}
	return &ledgerRows{values: [][]driver.Value{{c.d.allocated, c.d.limit, c.d.enabled, c.d.readOnly, 1 - c.d.lossy}}}, nil
}

func (c *ledgerConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	c.d.updates++
	if c.d.updateErr != nil {
		return nil, c.d.updateErr
	}
	if !strings.Contains(query, "UPDATE encryption_key_usage") || len(args) != 4 {
		return nil, errors.New("unexpected statement")
	}
	n, limit, least := args[0].Value.(int64), args[2].Value.(int64), args[3].Value.(int64)
	if id, ok := args[1].Value.([]byte); !ok || string(id) != "k" {
		return nil, errors.New("the key ID must be sent as bytes")
	}
	changed := int64(0)
	if c.d.enabled == 1 && limit == c.d.limit && c.d.limit-c.d.allocated >= least && n == least {
		c.pending, changed = n, 1
	}
	if c.d.affected != nil {
		changed = *c.d.affected
	}
	return ledgerResult{changed, c.d.noCount}, nil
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

type ledgerResult struct {
	n       int64
	noCount bool
}

func (r ledgerResult) LastInsertId() (int64, error) { return 0, errors.New("not supported") }
func (r ledgerResult) RowsAffected() (int64, error) {
	if r.noCount {
		return 0, errors.New("no count")
	}
	return r.n, nil
}

type ledgerRows struct{ values [][]driver.Value }

func (r *ledgerRows) Columns() []string {
	return []string{"allocated", "max_encryptions", "enabled", "read_only", "durable"}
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

func ledgerAllocator(t *testing.T, d *ledgerDriver) *mysql.Allocator {
	t.Helper()
	db := sql.OpenDB(d)
	t.Cleanup(func() { _ = db.Close() })
	a, err := mysql.NewAllocator(db)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// The double behaves like the table for the plain cases, so the tests below
// exercise the Allocator and not only the double.
func TestDriverDoubleGrants(t *testing.T) {
	d := &ledgerDriver{limit: 23, enabled: 1}
	a := ledgerAllocator(t, d)
	var got []uint64
	for range 5 {
		n, err := a.Allocate(context.Background(), "k", 23, 10)
		if err != nil {
			if !errors.Is(err, mysql.ErrNotGranted) {
				t.Fatal(err)
			}
			continue
		}
		got = append(got, n)
	}
	if len(got) != 3 || got[0] != 10 || got[1] != 10 || got[2] != 3 || d.allocated != 23 {
		t.Fatalf("grants %v, recorded %d", got, d.allocated)
	}
	if n, err := a.Allocate(context.Background(), "k", 24, 10); !errors.Is(err, mysql.ErrNotGranted) || n != 0 {
		t.Fatalf("got %d, %v for another limit", n, err)
	}
	// A refusal is decided from the locked row: nothing is updated or
	// committed.
	if d.updates != 3 || d.commits != 3 || d.rollbacks != 3 {
		t.Fatalf("%d updates, %d commits, %d rollbacks, want 3 of each", d.updates, d.commits, d.rollbacks)
	}
}

// The database recorded the grant, but the commit reports an error: the
// acknowledgment was lost. The caller gets no slots, and the Allocator does
// not ask again on its own.
func TestAmbiguousCommitGrantsNothing(t *testing.T) {
	lost := errors.New("connection reset during commit")
	d := &ledgerDriver{limit: 100, enabled: 1, commitErr: lost}
	a := ledgerAllocator(t, d)

	n, err := a.Allocate(context.Background(), "k", 100, 10)
	if n != 0 || !errors.Is(err, lost) || errors.Is(err, mysql.ErrNotGranted) {
		t.Fatalf("got %d, %v, want 0 and the commit error", n, err)
	}
	if d.selects != 1 || d.updates != 1 || d.commits != 1 {
		t.Fatalf("%d selects, %d updates, %d commits, want one of each: no second grant", d.selects, d.updates, d.commits)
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

// A failed statement, a record outside its range and an update that did not
// change exactly one row are errors — not refusals — and the transaction is
// rolled back instead of committed. None of them is repeated.
func TestFailuresRollBack(t *testing.T) {
	zero, two := int64(0), int64(2)
	deadlock := errors.New("Error 1213 (40001): Deadlock found when trying to get lock")
	for name, d := range map[string]*ledgerDriver{
		"select error":     {limit: 100, enabled: 1, selectErr: deadlock},
		"update error":     {limit: 100, enabled: 1, updateErr: deadlock},
		"no row changed":   {limit: 100, enabled: 1, affected: &zero},
		"two rows changed": {limit: 100, enabled: 1, affected: &two},
		"unknown count":    {limit: 100, enabled: 1, noCount: true},
	} {
		a := ledgerAllocator(t, d)
		n, err := a.Allocate(context.Background(), "k", 100, 10)
		if n != 0 || err == nil || errors.Is(err, mysql.ErrNotGranted) || errors.Is(err, mysql.ErrInvalidArgument) {
			t.Errorf("%s: got %d, %v", name, n, err)
		}
		if d.commits != 0 || d.rollbacks != 1 || d.selects != 1 || d.updates > 1 {
			t.Errorf("%s: %d commits, %d rollbacks, %d selects, %d updates", name, d.commits, d.rollbacks, d.selects, d.updates)
		}
	}
}

// A record that the table's constraints rule out is an error, and nothing is
// added to it.
// A server that reports itself read-only gets no update.
func TestReadOnlyServerIsRefused(t *testing.T) {
	d := &ledgerDriver{limit: 100, enabled: 1, readOnly: 1}
	n, err := ledgerAllocator(t, d).Allocate(context.Background(), "k", 100, 10)
	if n != 0 || !errors.Is(err, mysql.ErrNotPrimary) {
		t.Fatalf("got %d, %v, want ErrNotPrimary", n, err)
	}
	if d.updates != 0 || d.commits != 0 || d.rollbacks != 1 || d.allocated != 0 {
		t.Fatalf("%d updates, %d commits, %d rollbacks, recorded %d", d.updates, d.commits, d.rollbacks, d.allocated)
	}
}

func TestRecordOutOfRangeIsAnError(t *testing.T) {
	for name, d := range map[string]*ledgerDriver{
		"limit 0":                {limit: 0, enabled: 1},
		"limit above 2^32":       {limit: 1<<32 + 1, enabled: 1},
		"negative allocated":     {limit: 100, allocated: -1, enabled: 1},
		"allocated above limit":  {limit: 100, allocated: 101, enabled: 1},
		"enabled neither 0 or 1": {limit: 100, enabled: 2},
	} {
		a := ledgerAllocator(t, d)
		n, err := a.Allocate(context.Background(), "k", 100, 10)
		if n != 0 || err == nil || errors.Is(err, mysql.ErrNotGranted) || errors.Is(err, mysql.ErrInvalidArgument) {
			t.Errorf("%s: got %d, %v", name, n, err)
		}
		if d.updates != 0 || d.commits != 0 || d.rollbacks != 1 {
			t.Errorf("%s: %d updates, %d commits, %d rollbacks", name, d.updates, d.commits, d.rollbacks)
		}
	}
}

// What the locked row says decides a refusal, without an update.
func TestRefusalsFromTheLockedRow(t *testing.T) {
	for name, d := range map[string]*ledgerDriver{
		"no row":       {missing: true},
		"disabled":     {limit: 100, enabled: 0},
		"exhausted":    {limit: 100, allocated: 100, enabled: 1},
		"lower limit":  {limit: 99, enabled: 1},
		"higher limit": {limit: 101, enabled: 1},
	} {
		a := ledgerAllocator(t, d)
		n, err := a.Allocate(context.Background(), "k", 100, 10)
		if n != 0 || !errors.Is(err, mysql.ErrNotGranted) {
			t.Errorf("%s: got %d, %v", name, n, err)
		}
		if d.updates != 0 || d.commits != 0 || d.rollbacks != 1 {
			t.Errorf("%s: %d updates, %d commits, %d rollbacks", name, d.updates, d.commits, d.rollbacks)
		}
	}
}

// A server that does not write every commit through to disk gets no update.
func TestServerThatLosesCommitsIsRefused(t *testing.T) {
	d := &ledgerDriver{limit: 100, enabled: 1, lossy: 1}
	n, err := ledgerAllocator(t, d).Allocate(context.Background(), "k", 100, 10)
	if n != 0 || !errors.Is(err, mysql.ErrNotDurable) {
		t.Fatalf("got %d, %v, want ErrNotDurable", n, err)
	}
	if d.updates != 0 || d.commits != 0 || d.rollbacks != 1 || d.allocated != 0 {
		t.Fatalf("%d updates, %d commits, %d rollbacks, recorded %d", d.updates, d.commits, d.rollbacks, d.allocated)
	}
}

// A record that shows fewer slots than the Allocator saw committed went
// back: nothing is granted for the key from then on, also when the record
// passes the old value again.
func TestRecordThatWentBackGrantsNothing(t *testing.T) {
	d := &ledgerDriver{limit: 100, enabled: 1}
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
	d.allocated, d.updates, d.commits, d.rollbacks = 49, 0, 0, 0
	d.mu.Unlock()
	if n, err := a.Allocate(ctx, "k", 100, 10); n != 0 || !errors.Is(err, mysql.ErrRecordWentBack) {
		t.Fatalf("after the restore: got %d, %v", n, err)
	}
	if d.updates != 0 || d.commits != 0 || d.rollbacks != 1 || d.allocated != 49 {
		t.Fatalf("%d updates, %d commits, %d rollbacks, recorded %d", d.updates, d.commits, d.rollbacks, d.allocated)
	}
	d.mu.Lock()
	d.allocated = 60
	selects := d.selects
	d.mu.Unlock()
	if n, err := a.Allocate(ctx, "k", 100, 10); n != 0 || !errors.Is(err, mysql.ErrRecordWentBack) {
		t.Fatalf("later: got %d, %v", n, err)
	}
	if d.selects != selects || d.allocated != 60 {
		t.Fatalf("the record was read or changed again: %d statements, recorded %d", d.selects-selects, d.allocated)
	}
	// A commit whose outcome is unknown does not raise the watermark.
	d3 := &ledgerDriver{limit: 100, enabled: 1, commitErr: errors.New("connection reset during commit")}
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
