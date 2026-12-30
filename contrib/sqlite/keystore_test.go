package sqlite_test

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

	"github.com/moznion/go-reseal/contrib/sqlite"
)

// --- a database that answers with prepared rows ---

// fakeDB answers every query for key sets with rows, or fails with err. It
// answers the question for the read_uncommitted setting with setting, 0
// unless set, with no row when noSetting is set, or fails with settingErr.
type fakeDB struct {
	rows       [][]driver.Value
	err        error
	rowsErr    error
	setting    driver.Value
	unknown    bool // the setting is NULL
	noSetting  bool
	settingErr error
	queries    atomic.Int64 // queries for key sets
	settings   atomic.Int64 // questions for the setting
	conns      atomic.Int64 // connections opened
	last       atomic.Value // the last query's text and arguments
}

type query struct {
	text string
	args []driver.Value
}

func (f *fakeDB) Connect(context.Context) (driver.Conn, error) {
	return &fakeConn{db: f, id: f.conns.Add(1)}, nil
}
func (f *fakeDB) Driver() driver.Driver { return nil }

type fakeConn struct {
	db *fakeDB
	id int64
	// asked is set once the setting was read on this connection.
	asked bool
}

func (c *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (c *fakeConn) Close() error                        { return nil }
func (c *fakeConn) Begin() (driver.Tx, error) {
	return nil, errors.New("the store must not open a transaction")
}
func (c *fakeConn) QueryContext(_ context.Context, text string, args []driver.NamedValue) (driver.Rows, error) {
	if text == "PRAGMA read_uncommitted" {
		c.db.settings.Add(1)
		c.asked = true
		switch {
		case c.db.settingErr != nil:
			return nil, c.db.settingErr
		case c.db.noSetting:
			return &fakeRows{cols: 1}, nil
		case c.db.setting == nil && !c.db.unknown:
			return &fakeRows{cols: 1, rows: [][]driver.Value{{int64(0)}}}, nil
		}
		return &fakeRows{cols: 1, rows: [][]driver.Value{{c.db.setting}}}, nil
	}
	if !c.asked {
		return nil, errors.New("the key sets were read on a connection whose setting was not read")
	}
	c.asked = false
	c.db.queries.Add(1)
	q := query{text: text}
	for _, a := range args {
		q.args = append(q.args, a.Value)
	}
	c.db.last.Store(q)
	if c.db.err != nil {
		return nil, c.db.err
	}
	return &fakeRows{cols: 10, rows: c.db.rows, err: c.db.rowsErr}, nil
}

type fakeRows struct {
	cols int
	rows [][]driver.Value
	err  error
}

func (r *fakeRows) Columns() []string { return make([]string, r.cols) }
func (r *fakeRows) Close() error      { return nil }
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

// row is one row of the store's query.
func row(name string, revision int64, lease any, version any, keyID any, enc, dec any, expires any, limit any) []driver.Value {
	return []driver.Value{name, revision, lease, version, keyID, enc, dec, expires, limit, schemeFor(version)}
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
	return row(name, 7, nil, version, fmt.Sprintf("k%d", version), int64(0), int64(1), nil, int64(10))
}

func newKeyStore(t *testing.T, db *sql.DB) *sqlite.KeyStore {
	t.Helper()
	s, err := sqlite.NewKeyStore(db)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var expiry = time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)

func TestKeyStoreArguments(t *testing.T) {
	if s, err := sqlite.NewKeyStore(nil); !errors.Is(err, sqlite.ErrInvalidArgument) || s != nil {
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
		if !errors.Is(err, sqlite.ErrInvalidArgument) || states != nil {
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

// The names reach the database as arguments, one placeholder each, whatever
// they contain; the statement itself never carries them.
func TestNamesAreSentAsArguments(t *testing.T) {
	fake := &fakeDB{}
	names := []string{`a"b`, "c,d')", "é\\"}
	if _, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), names); err != nil {
		t.Fatal(err)
	}
	q := fake.last.Load().(query)
	if len(q.args) != len(names) || !strings.Contains(q.text, "IN (?, ?, ?)") {
		t.Fatalf("%d arguments, statement %q", len(q.args), q.text)
	}
	for i, name := range names {
		if q.args[i] != name {
			t.Errorf("argument %d is %#v", i, q.args[i])
		}
		if strings.Contains(q.text, name) {
			t.Errorf("the statement carries the name %q", name)
		}
	}
}

// A key set whose rows hold values outside the schema's ranges is left out;
// the others are returned.
func TestOutOfRangeRowsAreLeftOut(t *testing.T) {
	no, yes := int64(0), int64(1)
	for name, bad := range map[string][]driver.Value{
		"revision 0":        row("bad", 0, nil, int64(1), "k1", no, yes, nil, int64(10)),
		"negative revision": row("bad", -1, nil, int64(1), "k1", no, yes, nil, int64(10)),
		"lease 0":           row("bad", 7, int64(0), int64(1), "k1", no, yes, nil, int64(10)),
		"lease too long":    row("bad", 7, int64(9223372037), int64(1), "k1", no, yes, nil, int64(10)),
		"generation 0":      row("bad", 7, nil, int64(0), "k1", no, yes, nil, int64(10)),
		"generation 2^32":   row("bad", 7, nil, int64(1)<<32, "k1", no, yes, nil, int64(10)),
		"no real key":       row("bad", 7, nil, int64(1), nil, no, yes, nil, int64(10)),
		"empty real key":    row("bad", 7, nil, int64(1), "", no, yes, nil, int64(10)),
		"no permission":     row("bad", 7, nil, int64(1), "k1", nil, yes, nil, int64(10)),
		"no read flag":      row("bad", 7, nil, int64(1), "k1", no, nil, nil, int64(10)),
		"write flag of 2":   row("bad", 7, nil, int64(1), "k1", int64(2), yes, nil, int64(10)),
		"read flag of -1":   row("bad", 7, nil, int64(1), "k1", no, int64(-1), nil, int64(10)),
		"limit 0":           row("bad", 7, nil, int64(1), "k1", no, yes, nil, int64(0)),
		"limit above 2^32":  row("bad", 7, nil, int64(1), "k1", no, yes, nil, int64(1)<<32+1),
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
	// A name that is no text is left out as well.
	fake := &fakeDB{rows: [][]driver.Value{good("a", 1), good("\xff", 1)}}
	if states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a"}); err != nil || len(states) != 1 || states[0].KeyName != "a" {
		t.Fatalf("%+v, %v", states, err)
	}
	// The limits themselves are accepted, and the deadline is an instant
	// in UTC with microseconds.
	fake = &fakeDB{rows: [][]driver.Value{row("ok", 1, int64(9223372036), int64(4294967295), "k", yes, yes, expiry.UnixMicro()+7, int64(1)<<32)}}
	states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"ok"})
	if err != nil || len(states) != 1 || states[0].Lease != 9223372036*time.Second {
		t.Fatalf("%+v, %v", states, err)
	}
	v := states[0].Versions[0]
	if v.Version != 4294967295 || v.MaxEncryptions != 1<<32 || !v.CanEncrypt || !v.CanDecrypt || v.KeyID != "k" ||
		!v.ExpiresAt.Equal(expiry.Add(7*time.Microsecond)) || v.ExpiresAt.Location() != time.UTC {
		t.Fatalf("%+v", v)
	}
}

// Errors of the driver are returned to the direct caller, wrapped, without
// a partial answer.
func TestDriverErrors(t *testing.T) {
	cause := errors.New("driver: connection lost")
	for name, fake := range map[string]*fakeDB{
		"query":    {err: cause},
		"rows":     {rows: [][]driver.Value{good("a", 1)}, rowsErr: cause},
		"bad type": {rows: [][]driver.Value{row("a", 7, nil, "not a number", "k1", int64(0), int64(1), nil, int64(10))}},
	} {
		states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a"})
		if err == nil || states != nil || !strings.HasPrefix(err.Error(), "reseal/sqlite: load key sets: ") {
			t.Errorf("%s: %v, %v", name, states, err)
		}
		if name != "bad type" && !errors.Is(err, cause) {
			t.Errorf("%s: the cause is lost: %v", name, err)
		}
	}
}

// A connection that may read uncommitted changes is not asked for the key
// sets: whatever it answered would confirm nothing.
func TestReadUncommittedIsRefused(t *testing.T) {
	for name, fake := range map[string]*fakeDB{
		"on":            {setting: int64(1)},
		"another value": {setting: int64(2)},
		"negative":      {setting: int64(-1)},
		"unknown":       {unknown: true},
		"no answer":     {noSetting: true},
	} {
		fake.rows = [][]driver.Value{good("a", 1), good("pii", 1)}
		states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a", "pii"})
		if !errors.Is(err, sqlite.ErrReadUncommitted) || states != nil {
			t.Errorf("%s: %v, %v", name, states, err)
		}
		if fake.settings.Load() != 1 || fake.queries.Load() != 0 {
			t.Errorf("%s: %d questions for the setting, %d queries for key sets", name, fake.settings.Load(), fake.queries.Load())
		}
	}
	// A setting that cannot be read is an error of the driver.
	cause := errors.New("driver failure")
	fake := &fakeDB{settingErr: cause, rows: [][]driver.Value{good("a", 1)}}
	states, err := newKeyStore(t, sql.OpenDB(fake)).Load(context.Background(), []string{"a"})
	if !errors.Is(err, cause) || errors.Is(err, sqlite.ErrReadUncommitted) || states != nil || fake.queries.Load() != 0 {
		t.Errorf("unreadable setting: %v, %v, %d queries", states, err, fake.queries.Load())
	}
}

// The setting is read on the connection that reads the key sets, before
// every read: the fake refuses a query for key sets on a connection whose
// setting was not read since its last query.
func TestSettingIsReadOnTheSameConnection(t *testing.T) {
	fake := &fakeDB{rows: [][]driver.Value{good("a", 1)}}
	db := sql.OpenDB(fake)
	s := newKeyStore(t, db)
	const loads = 50
	done := make(chan error, loads)
	for range loads {
		go func() {
			states, err := s.Load(context.Background(), []string{"a"})
			if err == nil && len(states) != 1 {
				err = fmt.Errorf("%d states", len(states))
			}
			done <- err
		}()
	}
	for range loads {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if fake.settings.Load() != loads || fake.queries.Load() != loads {
		t.Fatalf("%d questions for the setting and %d queries for %d loads", fake.settings.Load(), fake.queries.Load(), loads)
	}
	if n := db.Stats().InUse; n != 0 {
		t.Fatalf("%d connections were not returned to the pool", n)
	}
}

// The scheme of a generation is read from its column. A generation of
// scheme 2 may be the current one without a limit. A scheme the library
// does not know leaves the key set out.
func TestSchemeColumn(t *testing.T) {
	fake := &fakeDB{rows: [][]driver.Value{good("a", 1), withScheme(row("x", 1, nil, int64(1), "k", int64(1), int64(1), expiry.UnixMicro(), nil), int64(2))}}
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
