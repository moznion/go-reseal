package postgres_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"

	"github.com/moznion/go-reseal/contrib/postgres"
)

// statements is a driver that records the statements it is given and answers
// none.
type statements struct{ seen []string }

var errNoAnswer = errors.New("test: no answer")

func (s *statements) Connect(context.Context) (driver.Conn, error) { return statementConn{s}, nil }
func (s *statements) Driver() driver.Driver                        { return nil }

type statementConn struct{ s *statements }

func (c statementConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (c statementConn) Close() error                        { return nil }
func (c statementConn) Begin() (driver.Tx, error)           { return nil, errors.New("not supported") }
func (c statementConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.s.seen = append(c.s.seen, query)
	return nil, errNoAnswer
}

// InSchema puts the schema, as a quoted identifier, before every name of a
// table: in the statement and in the names whose kind of table is checked.
// Names the statements cannot hold are refused, and so is a store without
// the option: the search_path would choose its tables.
func TestInSchema(t *testing.T) {
	for name, opts := range map[string][]postgres.Option{"no option": nil, "nil option": {nil}} {
		db := sql.OpenDB(&statements{})
		if s, err := postgres.NewKeyStore(db, opts...); !errors.Is(err, postgres.ErrInvalidArgument) || s != nil {
			t.Errorf("KeyStore, %s: %v", name, err)
		}
		if s, err := postgres.NewWrappedKeyStore(db, opts...); !errors.Is(err, postgres.ErrInvalidArgument) || s != nil {
			t.Errorf("WrappedKeyStore, %s: %v", name, err)
		}
		_ = db.Close()
	}
	for name, schema := range map[string]string{"empty": "", "NUL": "a\x00b", "quote": "a'b", "backslash": "a\\b", "invalid UTF-8": "\xff"} {
		db := sql.OpenDB(&statements{})
		if _, err := postgres.NewKeyStore(db, postgres.InSchema(schema)); !errors.Is(err, postgres.ErrInvalidArgument) {
			t.Errorf("KeyStore, %s: %v", name, err)
		}
		if _, err := postgres.NewWrappedKeyStore(db, postgres.InSchema(schema)); !errors.Is(err, postgres.ErrInvalidArgument) {
			t.Errorf("WrappedKeyStore, %s: %v", name, err)
		}
		_ = db.Close()
	}
	d := &statements{}
	db := sql.OpenDB(d)
	defer func() { _ = db.Close() }()
	s, err := postgres.NewKeyStore(db, nil, postgres.InSchema(`Re"seal`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(context.Background(), []string{"pii"}); !errors.Is(err, errNoAnswer) || len(d.seen) != 1 {
		t.Fatalf("%v, %d statements", err, len(d.seen))
	}
	for _, table := range []string{"encryption_key_sets", "encryption_key_versions"} {
		qualified := `"Re""seal".` + table
		if n := strings.Count(d.seen[0], table); n != 2 || strings.Count(d.seen[0], qualified) != n || !strings.Contains(d.seen[0], "'"+qualified+"'::pg_catalog.regclass") {
			t.Fatalf("%s in the statement:\n%s", table, d.seen[0])
		}
	}
}
