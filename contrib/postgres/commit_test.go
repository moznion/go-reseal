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
// Names the statements cannot hold are refused.
func TestInSchema(t *testing.T) {
	for name, schema := range map[string]string{"empty": "", "NUL": "a\x00b", "quote": "a'b", "backslash": "a\\b", "invalid UTF-8": "\xff"} {
		db := sql.OpenDB(&statements{})
		if _, err := postgres.NewKeyStore(db, postgres.InSchema(schema)); !errors.Is(err, postgres.ErrInvalidArgument) {
			t.Errorf("KeyStore, %s: %v", name, err)
		}
		if _, err := postgres.NewWrappedKeyStore(db, postgres.InSchema(schema)); !errors.Is(err, postgres.ErrInvalidArgument) {
			t.Errorf("WrappedKeyStore, %s: %v", name, err)
		}
		if _, err := postgres.NewIdentityStore(db, postgres.InSchema(schema)); !errors.Is(err, postgres.ErrInvalidArgument) {
			t.Errorf("IdentityStore, %s: %v", name, err)
		}
		_ = db.Close()
	}
	statement := func(opts ...postgres.Option) string {
		t.Helper()
		d := &statements{}
		db := sql.OpenDB(d)
		defer func() { _ = db.Close() }()
		s, err := postgres.NewKeyStore(db, opts...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Load(context.Background(), []string{"pii"}); !errors.Is(err, errNoAnswer) || len(d.seen) != 1 {
			t.Fatalf("%v, %d statements", err, len(d.seen))
		}
		return d.seen[0]
	}
	plain, named := statement(nil), statement(nil, postgres.InSchema(`Re"seal`))
	for _, table := range []string{"encryption_key_sets", "encryption_key_versions"} {
		qualified := `"Re""seal".` + table
		if n := strings.Count(plain, table); n != 2 || strings.Count(named, table) != n || strings.Count(named, qualified) != n || !strings.Contains(named, "'"+qualified+"'::pg_catalog.regclass") {
			t.Fatalf("%s in the statement:\n%s", table, named)
		}
	}
	// Without the option the statement is the one of the package.
	if strings.Contains(plain, `".`) {
		t.Fatalf("statement:\n%s", plain)
	}
}
