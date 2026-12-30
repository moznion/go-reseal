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
	"github.com/moznion/go-reseal/managed"
)

// identityDriver is a test double for a database with the table of
// identities. A row counts once its transaction is committed, and the
// commit can fail.
type identityDriver struct {
	mu        sync.Mutex
	rows      map[string]string // committed: real key ID to fingerprint
	readOnly  int64
	lossy     int64 // 1 when the server does not write every commit to disk
	commitErr error // returned by Commit, which then records nothing
	inserts   int
	commits   int
	rollbacks int
	begun     []driver.TxOptions
}

func (d *identityDriver) Connect(context.Context) (driver.Conn, error) {
	return &identityConn{d: d}, nil
}
func (d *identityDriver) Driver() driver.Driver { return nil }

type identityConn struct {
	d       *identityDriver
	inTx    bool
	pending map[string]string
}

func (c *identityConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (c *identityConn) Close() error                        { return nil }
func (c *identityConn) Begin() (driver.Tx, error)           { return nil, errors.New("not supported") }
func (c *identityConn) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	c.d.begun = append(c.d.begun, opts)
	c.inTx, c.pending = true, map[string]string{}
	return c, nil
}

func (c *identityConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if !c.inTx {
		return nil, errors.New("a statement outside the transaction")
	}
	if rows, ok := describe(query, ""); ok {
		return rows, nil
	}
	if strings.Contains(query, "@@global.read_only") && len(args) == 0 {
		return &identityRowsOf{values: []driver.Value{c.d.readOnly, 1 - c.d.lossy}}, nil
	}
	if !strings.Contains(query, "COUNT(*)") || len(args) != 4 {
		return nil, errors.New("unexpected statement")
	}
	id, print := string(args[0].Value.([]byte)), string(args[1].Value.([]byte))
	var rows, recorded int64
	for _, table := range []map[string]string{c.d.rows, c.pending} {
		for k, v := range table {
			if k == id || v == print {
				rows++
			}
			if k == id && v == print {
				recorded++
			}
		}
	}
	return &identityRowsOf{values: []driver.Value{rows, recorded}}, nil
}

func (c *identityConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if !c.inTx || !strings.Contains(query, "INSERT INTO encryption_key_identities") || len(args) != 4 {
		return nil, errors.New("unexpected statement")
	}
	c.d.inserts++
	id, print := string(args[0].Value.([]byte)), string(args[1].Value.([]byte))
	for k, v := range c.d.rows {
		if k == id || v == print {
			return driver.RowsAffected(0), nil
		}
	}
	c.pending[id] = print
	return driver.RowsAffected(1), nil
}

func (c *identityConn) Commit() error {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	c.d.commits++
	c.inTx = false
	if c.d.commitErr != nil {
		return c.d.commitErr
	}
	for k, v := range c.pending {
		c.d.rows[k] = v
	}
	return nil
}

func (c *identityConn) Rollback() error {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	c.d.rollbacks++
	c.inTx = false
	return nil
}

type identityRowsOf struct{ values []driver.Value }

func (r *identityRowsOf) Columns() []string { return []string{"a", "b"} }
func (r *identityRowsOf) Close() error      { return nil }
func (r *identityRowsOf) Next(dest []driver.Value) error {
	if r.values == nil {
		return io.EOF
	}
	copy(dest, r.values)
	r.values = nil
	return nil
}

func fakeIdentities(t *testing.T, d *identityDriver) *mysql.IdentityStore {
	t.Helper()
	if d.rows == nil {
		d.rows = map[string]string{}
	}
	db := sql.OpenDB(d)
	t.Cleanup(func() { _ = db.Close() })
	s, err := mysql.NewIdentityStore(db)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A claim is confirmed only when its commit succeeded: a commit that fails
// confirms nothing, although the insert and the read before it saw the
// row, and the next claim asks the database again.
func TestIdentityClaimNeedsItsCommit(t *testing.T) {
	lost := errors.New("connection reset during commit")
	d := &identityDriver{commitErr: lost}
	s := fakeIdentities(t, d)
	for range 2 {
		if err := s.Claim(context.Background(), "k1", [32]byte{1}); !errors.Is(err, lost) {
			t.Fatalf("got %v, want the error of the commit", err)
		}
	}
	if d.inserts != 2 || d.commits != 2 || len(d.rows) != 0 {
		t.Fatalf("%d inserts, %d commits, %d rows", d.inserts, d.commits, len(d.rows))
	}
	d.commitErr = nil
	if err := s.Claim(context.Background(), "k1", [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	if len(d.rows) != 1 || d.commits != 3 {
		t.Fatalf("%d rows, %d commits", len(d.rows), d.commits)
	}
	// A conflict commits nothing.
	if err := s.Claim(context.Background(), "k2", [32]byte{1}); !errors.Is(err, managed.ErrKeyIdentityConflict) {
		t.Fatal(err)
	}
	if d.commits != 3 || len(d.rows) != 1 {
		t.Fatalf("after a conflict: %d commits, %d rows", d.commits, len(d.rows))
	}
	for _, opts := range d.begun {
		if sql.IsolationLevel(opts.Isolation) != sql.LevelReadCommitted || opts.ReadOnly {
			t.Fatalf("transaction options %+v", opts)
		}
	}
}

// A server that is read-only, or that does not write every commit through
// to disk, confirms nothing and is not written to.
func TestIdentityClaimNeedsADurablePrimary(t *testing.T) {
	for name, tc := range map[string]struct {
		d    *identityDriver
		want error
	}{
		"read-only":   {&identityDriver{readOnly: 1}, mysql.ErrNotPrimary},
		"not durable": {&identityDriver{lossy: 1}, mysql.ErrNotDurable},
	} {
		s := fakeIdentities(t, tc.d)
		if err := s.Claim(context.Background(), "k1", [32]byte{1}); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
		if tc.d.inserts != 0 || tc.d.commits != 0 || len(tc.d.rows) != 0 {
			t.Errorf("%s: %d inserts, %d commits, %d rows", name, tc.d.inserts, tc.d.commits, len(tc.d.rows))
		}
	}
}
