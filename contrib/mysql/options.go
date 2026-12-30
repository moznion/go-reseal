package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Option configures an Allocator, a KeyStore or a WrappedKeyStore.
type Option func(*options)

type options struct {
	database string
	err      error
}

// InDatabase makes the statements name their tables in the given database
// instead of the default database of the connection. Such a name does not
// depend on the connection settings or on a USE statement that ran on the
// connection.
//
// The name is used as it is written, as a quoted identifier. It must be
// non-empty UTF-8 of at most 64 characters without NUL, backtick, quote or
// backslash characters; the constructor fails with [ErrInvalidArgument]
// otherwise.
//
// A name with a database does not keep a temporary table of the session
// from standing in for the table: MySQL resolves it first with or without
// a database. Every call therefore checks the table; see [ErrUnusableTable].
func InDatabase(name string) Option {
	return func(o *options) {
		if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 64 || strings.ContainsAny(name, "\x00`'\"\\") {
			o.err = fmt.Errorf("%w: a database name must be non-empty UTF-8 of at most 64 characters without NUL, backtick, quote or backslash", ErrInvalidArgument)
			return
		}
		o.database = name
	}
}

func apply(opts []Option) (options, error) {
	var o options
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return o, o.err
}

// tables matches the names of the tables in the statements of this package.
var tables = regexp.MustCompile(`\bencryption_(?:key_usage|key_sets|key_versions|key_identities|wrapped_keys)\b`)

// in returns the statement with every table named in the database of o, or
// unchanged when o names none.
func (o options) in(statement string) string {
	if o.database == "" {
		return statement
	}
	database := "`" + o.database + "`."
	return tables.ReplaceAllStringFunc(statement, func(table string) string { return database + table })
}

// ErrUnusableTable reports that a table name of this package resolves to
// something other than a permanent InnoDB table: a temporary table of the
// session, which MySQL finds before the permanent one and which holds
// another record, a view, or a table of an engine without transactions.
var ErrUnusableTable = errors.New("reseal/mysql: the table is temporary, a view or not an InnoDB table")

// querier is what a connection and a transaction have in common.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// usable checks, on the connection that will run the statements, that the
// table is a permanent InnoDB table. SHOW CREATE TABLE describes what the
// name resolves to on this connection, a temporary table included; the
// information schema does not list temporary tables.
func (o options) usable(ctx context.Context, q querier, table string) error {
	rows, err := q.QueryContext(ctx, o.in("SHOW CREATE TABLE "+table))
	if err != nil {
		return fmt.Errorf("reseal/mysql: describe %s: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	columns, err := rows.Columns()
	if err != nil {
		return fmt.Errorf("reseal/mysql: describe %s: %w", table, err)
	}
	// A view is described with four columns.
	if len(columns) != 2 || !rows.Next() {
		if err := rows.Err(); err != nil {
			return fmt.Errorf("reseal/mysql: describe %s: %w", table, err)
		}
		return fmt.Errorf("%w: %s", ErrUnusableTable, table)
	}
	var name, ddl []byte
	if err := rows.Scan(&name, &ddl); err != nil {
		return fmt.Errorf("reseal/mysql: describe %s: %w", table, err)
	}
	if !permanentInnoDB(string(ddl)) {
		return fmt.Errorf("%w: %s", ErrUnusableTable, table)
	}
	return rows.Err()
}

// permanentInnoDB reports whether the text of SHOW CREATE TABLE describes
// a permanent InnoDB table. A temporary table begins with CREATE TEMPORARY
// TABLE; the engine follows the closing parenthesis of the column list.
func permanentInnoDB(ddl string) bool {
	return strings.HasPrefix(ddl, "CREATE TABLE ") && strings.Contains(ddl, "\n) ENGINE=InnoDB")
}
