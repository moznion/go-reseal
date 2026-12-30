package postgres_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moznion/go-reseal/contrib/postgres"
)

// The tests of this package run without a database: a driver that answers
// with prepared rows stands in for PostgreSQL. The tests against a real
// PostgreSQL are in the module integration.

func newKeyStore(t *testing.T, db *sql.DB) *postgres.KeyStore {
	t.Helper()
	s, err := postgres.NewKeyStore(db)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var expiry = time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)

func TestKeyStoreArguments(t *testing.T) {
	if s, err := postgres.NewKeyStore(nil); !errors.Is(err, postgres.ErrInvalidArgument) || s != nil {
		t.Fatalf("got %v", err)
	}
	fake := &fakeDB{}
	s := newKeyStore(t, sql.OpenDB(fake))
	for name, keyNames := range map[string][]string{
		"empty name":    {"pii", ""},
		"invalid UTF-8": {"pii\xff"},
		"NUL":           {"pi\x00i"},
	} {
		states, err := s.Load(context.Background(), keyNames)
		if !errors.Is(err, postgres.ErrInvalidArgument) || states != nil {
			t.Errorf("%s: %v, %v", name, states, err)
		}
	}
	if states, err := s.Load(context.Background(), nil); err != nil || states != nil {
		t.Errorf("no names: %v, %v", states, err)
	}
	if fake.queries.Load() != 0 {
		t.Fatalf("%d queries for arguments that need none", fake.queries.Load())
	}
}

// fakeDB answers every query with rows, or fails with err.
type fakeDB struct {
	rows    [][]driver.Value
	err     error
	rowsErr error
	queries atomic.Int64
	lastArg atomic.Value
}

func (f *fakeDB) Connect(context.Context) (driver.Conn, error) { return &fakeConn{f}, nil }
func (f *fakeDB) Driver() driver.Driver                        { return nil }

type fakeConn struct{ db *fakeDB }

func (c *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (c *fakeConn) Close() error                        { return nil }
func (c *fakeConn) Begin() (driver.Tx, error) {
	return nil, errors.New("the store must not open a transaction")
}
func (c *fakeConn) QueryContext(_ context.Context, _ string, args []driver.NamedValue) (driver.Rows, error) {
	c.db.queries.Add(1)
	if len(args) == 1 {
		c.db.lastArg.Store(args[0].Value)
	}
	if c.db.err != nil {
		return nil, c.db.err
	}
	return &fakeRows{rows: c.db.rows, err: c.db.rowsErr}, nil
}

type fakeRows struct {
	rows [][]driver.Value
	err  error
}

func (r *fakeRows) Columns() []string {
	return []string{"recovery", "key_name", "revision", "lease_seconds", "version", "key_id", "can_encrypt", "can_decrypt", "expires_at", "max_encryptions", "scheme"}
}
func (r *fakeRows) Close() error { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		if r.err != nil {
			return r.err
		}
		return io.EOF
	}
	copy(dest, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

func row(recovery bool, name string, revision int64, lease any, version any, keyID any, enc, dec any, expires any, limit any) []driver.Value {
	return []driver.Value{recovery, name, revision, lease, version, keyID, enc, dec, expires, limit, schemeFor(version)}
}

// schemeFor is the scheme column of a row: scheme 1 for a generation, NULL
// for a key set without one.
func schemeFor(version any) any {
	if version == nil {
		return nil
	}
	return int64(1)
}

// withScheme returns r with another value in the scheme column.
func withScheme(r []driver.Value, scheme any) []driver.Value {
	r = append([]driver.Value(nil), r...)
	r[len(r)-1] = scheme
	return r
}

func good(name string, version int64) []driver.Value {
	return row(false, name, 7, nil, version, fmt.Sprintf("k%d", version), false, true, nil, int64(10))
}

// An answer from a database in recovery confirms nothing.
func TestStandbyIsRefused(t *testing.T) {
	fake := &fakeDB{rows: [][]driver.Value{good("a", 1), row(true, "pii", 7, nil, int64(1), "k1", true, true, expiry, int64(10))}}
	states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a", "pii"})
	if !errors.Is(err, postgres.ErrNotPrimary) || states != nil {
		t.Fatalf("%v, %v", states, err)
	}
}

// The names reach the database as one JSON array, whatever they contain.
func TestNamesAreSentAsJSON(t *testing.T) {
	fake := &fakeDB{}
	if _, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{`a"b`, "c,d", "é\\"}); err != nil {
		t.Fatal(err)
	}
	if got := fake.lastArg.Load(); got != `["a\"b","c,d","é\\"]` {
		t.Fatalf("argument %q", got)
	}
}

// A key set whose rows hold values outside the schema's ranges is left out;
// the others are returned.
func TestOutOfRangeRowsAreLeftOut(t *testing.T) {
	for name, bad := range map[string][]driver.Value{
		"revision 0":        row(false, "bad", 0, nil, int64(1), "k1", false, true, nil, int64(10)),
		"negative revision": row(false, "bad", -1, nil, int64(1), "k1", false, true, nil, int64(10)),
		"lease 0":           row(false, "bad", 7, int64(0), int64(1), "k1", false, true, nil, int64(10)),
		"lease too long":    row(false, "bad", 7, int64(9223372037), int64(1), "k1", false, true, nil, int64(10)),
		"generation 0":      row(false, "bad", 7, nil, int64(0), "k1", false, true, nil, int64(10)),
		"generation 2^32":   row(false, "bad", 7, nil, int64(1)<<32, "k1", false, true, nil, int64(10)),
		"no real key":       row(false, "bad", 7, nil, int64(1), nil, false, true, nil, int64(10)),
		"no permission":     row(false, "bad", 7, nil, int64(1), "k1", nil, true, nil, int64(10)),
		"no read flag":      row(false, "bad", 7, nil, int64(1), "k1", false, nil, nil, int64(10)),
		"limit 0":           row(false, "bad", 7, nil, int64(1), "k1", false, true, nil, int64(0)),
		"limit above 2^32":  row(false, "bad", 7, nil, int64(1), "k1", false, true, nil, int64(1)<<32+1),
	} {
		// The bad row is the second of three of its key set, between two
		// other key sets.
		fake := &fakeDB{rows: [][]driver.Value{good("a", 1), good("bad", 5), bad, good("bad", 6), good("c", 1), good("c", 2)}}
		states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a", "bad", "c"})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var names []string
		for _, st := range states {
			names = append(names, fmt.Sprintf("%s/%d", st.KeyName, len(st.Versions)))
		}
		if !reflect.DeepEqual(names, []string{"a/1", "c/2"}) {
			t.Errorf("%s: %v", name, names)
		}
	}
	// The limits themselves are accepted.
	fake := &fakeDB{rows: [][]driver.Value{row(false, "ok", 1, int64(9223372036), int64(4294967295), "k", true, true, expiry, int64(1)<<32)}}
	states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"ok"})
	if err != nil || len(states) != 1 || states[0].Lease != 9223372036*time.Second || states[0].Versions[0].Version != 4294967295 || states[0].Versions[0].MaxEncryptions != 1<<32 {
		t.Fatalf("%+v, %v", states, err)
	}
}

// Errors of the driver are returned to the direct caller, wrapped, without
// a partial answer.
func TestDriverErrors(t *testing.T) {
	cause := errors.New("driver: connection lost")
	for name, fake := range map[string]*fakeDB{
		"query":    {err: cause},
		"rows":     {rows: [][]driver.Value{good("a", 1)}, rowsErr: cause},
		"bad type": {rows: [][]driver.Value{row(false, "a", 7, nil, "not a number", "k1", false, true, nil, int64(10))}},
	} {
		states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a"})
		if err == nil || states != nil || !strings.HasPrefix(err.Error(), "reseal/postgres: load key sets: ") {
			t.Errorf("%s: %v, %v", name, states, err)
		}
		if name != "bad type" && !errors.Is(err, cause) {
			t.Errorf("%s: the cause is lost: %v", name, err)
		}
	}
}

// The scheme of a generation is read from its column. A generation of
// scheme 2 may be the current one without a limit. A scheme the library
// does not know leaves the key set out.
func TestSchemeColumn(t *testing.T) {
	fake := &fakeDB{rows: [][]driver.Value{good("a", 1), withScheme(row(false, "x", 1, nil, int64(1), "k", true, true, expiry, nil), int64(2))}}
	states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a", "x"})
	if err != nil || len(states) != 2 || len(states[0].Versions) != 1 || len(states[1].Versions) != 1 {
		t.Fatalf("%+v, %v", states, err)
	}
	if v := states[0].Versions[0]; v.Scheme != 1 {
		t.Errorf("scheme %d, want 1", v.Scheme)
	}
	if v := states[1].Versions[0]; v.Scheme != 2 || v.MaxEncryptions != 0 || !v.CanEncrypt {
		t.Errorf("%+v", v)
	}
	for name, scheme := range map[string]any{"scheme 0": int64(0), "scheme 3": int64(3), "scheme -1": int64(-1), "scheme 257": int64(257), "no scheme": nil} {
		fake := &fakeDB{rows: [][]driver.Value{good("a", 1), good("bad", 5), withScheme(good("bad", 6), scheme), good("c", 1)}}
		states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a", "bad", "c"})
		if err != nil || len(states) != 2 || states[0].KeyName != "a" || states[1].KeyName != "c" {
			t.Errorf("%s: %+v, %v", name, states, err)
		}
	}
}
