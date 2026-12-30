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
	"github.com/moznion/go-reseal/managed"
)

// identityDriver is a test double for a database with the table of
// identities. A row counts once its transaction is committed, and the
// commit can fail.
type identityDriver struct {
	mu        sync.Mutex
	rows      map[string]string // committed: real key ID to fingerprint
	commitErr error             // returned by Commit, which then records nothing
	// What the server reports about itself; the zero values stand for a
	// primary that writes through to disk.
	synchronous string
	fsync       string
	recovery    bool
	inserts     int
	commits     int
	rollbacks   int
	begun       []driver.TxOptions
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
	if strings.Contains(query, "synchronous_commit") && len(args) == 0 {
		synchronous, fsync := c.d.synchronous, c.d.fsync
		if synchronous == "" {
			synchronous = "on"
		}
		if fsync == "" {
			fsync = "on"
		}
		return &identityRowsOf{values: []driver.Value{synchronous, fsync, c.d.recovery}}, nil
	}
	if !strings.Contains(query, "encryption_key_identities") || len(args) != 2 {
		return nil, errors.New("unexpected statement")
	}
	id, print := args[0].Value.(string), string(args[1].Value.([]byte))
	recorded := int64(0)
	if c.d.rows[id] == print || c.pending[id] == print {
		recorded = 1
	}
	return &identityRowsOf{values: []driver.Value{true, recorded}}, nil
}

func (c *identityConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if !c.inTx || !strings.Contains(query, "INSERT INTO encryption_key_identities") || len(args) != 2 {
		return nil, errors.New("unexpected statement")
	}
	c.d.inserts++
	id, print := args[0].Value.(string), string(args[1].Value.([]byte))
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

func (r *identityRowsOf) Columns() []string { return make([]string, len(r.values)) }
func (r *identityRowsOf) Close() error      { return nil }
func (r *identityRowsOf) Next(dest []driver.Value) error {
	if r.values == nil {
		return io.EOF
	}
	copy(dest, r.values)
	r.values = nil
	return nil
}

func fakeIdentities(t *testing.T, d *identityDriver) *postgres.IdentityStore {
	t.Helper()
	if d.rows == nil {
		d.rows = map[string]string{}
	}
	db := sql.OpenDB(d)
	t.Cleanup(func() { _ = db.Close() })
	s, err := postgres.NewIdentityStore(db)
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

// A server in recovery, one that runs with fsync off, and a transaction
// that could not be made to wait for its commit confirm nothing and are
// not written to.
func TestIdentityClaimNeedsADurablePrimary(t *testing.T) {
	for name, tc := range map[string]struct {
		d    *identityDriver
		want error
	}{
		"in recovery":                    {&identityDriver{recovery: true}, postgres.ErrNotPrimary},
		"fsync off":                      {&identityDriver{fsync: "off"}, postgres.ErrNotDurable},
		"synchronous_commit stays off":   {&identityDriver{synchronous: "off"}, postgres.ErrNotDurable},
		"synchronous_commit stays local": {&identityDriver{synchronous: "local"}, postgres.ErrNotDurable},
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
