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
	c.d.queries++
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
	return &ledgerRows{values: []int64{n}}, nil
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

type ledgerRows struct{ values []int64 }

func (r *ledgerRows) Columns() []string { return []string{"n"} }
func (r *ledgerRows) Close() error      { return nil }
func (r *ledgerRows) Next(dest []driver.Value) error {
	if len(r.values) == 0 {
		return io.EOF
	}
	dest[0], r.values = r.values[0], r.values[1:]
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
