package mysql_test

import (
	"database/sql/driver"
	"io"
	"strings"
)

// permanentDDL is what SHOW CREATE TABLE answers for a permanent InnoDB
// table.
const permanentDDL = "CREATE TABLE `t` (\n  `a` int NOT NULL\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"

// describe answers SHOW CREATE TABLE for the drivers of the tests; ok is
// false for another statement. An empty ddl stands for a permanent InnoDB
// table.
func describe(query, ddl string) (rows driver.Rows, ok bool) {
	if !strings.HasPrefix(query, "SHOW CREATE TABLE ") {
		return nil, false
	}
	if ddl == "" {
		ddl = permanentDDL
	}
	return &describeRows{ddl: ddl}, true
}

type describeRows struct {
	ddl  string
	done bool
}

func (r *describeRows) Columns() []string { return []string{"Table", "Create Table"} }
func (r *describeRows) Close() error      { return nil }
func (r *describeRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0], dest[1] = []byte("t"), []byte(r.ddl)
	return nil
}
